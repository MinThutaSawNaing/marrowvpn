#include "smtp.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using SocketFd = SOCKET;
static constexpr SocketFd kInvalidSocket = INVALID_SOCKET;
#else
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using SocketFd = int;
static constexpr SocketFd kInvalidSocket = -1;
#endif

#include <cstring>
#include <iostream>
#include <sstream>
#include <vector>

namespace awg {

namespace {

void close_socket(SocketFd fd) {
    if (fd == kInvalidSocket) return;
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
}

std::string base64_encode(const std::string& in) {
    static const char* kTab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    int val = 0, valb = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(kTab[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) out.push_back(kTab[((val << 8) >> (valb + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

std::string sanitize_header(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c != '\r' && c != '\n') out.push_back(c);
    }
    return out;
}

class SmtpConn {
public:
    ~SmtpConn() { close_all(); }

    bool connect_tcp(const std::string& host, int port, std::string& err) {
        struct addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;

        struct addrinfo* res = nullptr;
        std::string port_str = std::to_string(port);
        int rc = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
        if (rc != 0 || !res) {
            err = "DNS lookup failed for SMTP host: " + host;
            return false;
        }

        for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
            SocketFd s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (s == kInvalidSocket) continue;

#ifdef _WIN32
            DWORD timeout_ms = 10000;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
#else
            struct timeval tv{10, 0};
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
            if (connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
                fd_ = s;
                break;
            }
            close_socket(s);
        }
        freeaddrinfo(res);

        if (fd_ == kInvalidSocket) {
            err = "Could not connect to SMTP server " + host + ":" + port_str;
            return false;
        }
        return true;
    }

    bool upgrade_tls(const std::string& host, std::string& err) {
        ctx_ = SSL_CTX_new(TLS_client_method());
        if (!ctx_) {
            err = "Failed to initialize OpenSSL context";
            return false;
        }
        SSL_CTX_set_default_verify_paths(ctx_);
        ssl_ = SSL_new(ctx_);
        if (!ssl_) {
            err = "Failed to create SSL object";
            return false;
        }
        SSL_set_tlsext_host_name(ssl_, host.c_str());
        SSL_set_fd(ssl_, static_cast<int>(fd_));
        if (SSL_connect(ssl_) != 1) {
            unsigned long e = ERR_get_error();
            char buf[256]{};
            ERR_error_string_n(e, buf, sizeof(buf));
            err = std::string("TLS handshake failed: ") + buf;
            return false;
        }
        return true;
    }

    bool send_raw(const std::string& data, std::string& err) {
        size_t sent = 0;
        while (sent < data.size()) {
            int n = ssl_
                ? SSL_write(ssl_, data.data() + sent, static_cast<int>(data.size() - sent))
                : static_cast<int>(send(fd_, data.data() + sent, static_cast<int>(data.size() - sent), 0));
            if (n <= 0) {
                err = "SMTP write failed or timed out";
                return false;
            }
            sent += static_cast<size_t>(n);
        }
        return true;
    }

    bool read_response(int& code_out, std::string& text_out, std::string& err) {
        text_out.clear();
        code_out = 0;
        std::string line;
        char ch = 0;
        while (true) {
            line.clear();
            while (true) {
                int n = ssl_ ? SSL_read(ssl_, &ch, 1) : static_cast<int>(recv(fd_, &ch, 1, 0));
                if (n <= 0) {
                    err = "SMTP read failed or timed out";
                    return false;
                }
                if (ch == '\n') break;
                if (ch != '\r') line.push_back(ch);
                if (line.size() > 4096) break;
            }
            text_out += line + "\n";
            if (line.size() >= 3 && std::isdigit(static_cast<unsigned char>(line[0])) &&
                std::isdigit(static_cast<unsigned char>(line[1])) &&
                std::isdigit(static_cast<unsigned char>(line[2]))) {
                code_out = std::stoi(line.substr(0, 3));
                if (line.size() == 3 || line[3] == ' ') break;
            } else {
                break;
            }
        }
        return true;
    }

    bool cmd(const std::string& line, int expected_min, int expected_max, std::string& resp_out, std::string& err) {
        if (!send_raw(line + "\r\n", err)) return false;
        int code = 0;
        if (!read_response(code, resp_out, err)) return false;
        if (code < expected_min || code > expected_max) {
            err = "SMTP error (" + std::to_string(code) + "): " + resp_out;
            return false;
        }
        return true;
    }

private:
    void close_all() {
        if (ssl_) {
            SSL_shutdown(ssl_);
            SSL_free(ssl_);
            ssl_ = nullptr;
        }
        if (ctx_) {
            SSL_CTX_free(ctx_);
            ctx_ = nullptr;
        }
        if (fd_ != kInvalidSocket) {
            close_socket(fd_);
            fd_ = kInvalidSocket;
        }
    }

    SocketFd fd_ = kInvalidSocket;
    SSL_CTX* ctx_ = nullptr;
    SSL* ssl_ = nullptr;
};

} // namespace

SmtpSendResult SmtpClient::send_email(
    const SmtpSettings& cfg,
    const std::string& to_email,
    const std::string& subject,
    const std::string& body_text,
    bool mock_mode) {
    SmtpSendResult res;

    if (to_email.empty() || to_email.find('@') == std::string::npos) {
        res.message = "Invalid recipient email address";
        return res;
    }

    // Allow mock SMTP testing when in MOCK_MODE with host == "mock"
    if (mock_mode && (cfg.host == "mock" || cfg.host == "localhost-mock")) {
        std::cout << "[SMTP MOCK] To: " << to_email << " | Subject: " << subject << "\n"
                  << "[SMTP MOCK] Body:\n" << body_text << "\n";
        res.ok = true;
        res.message = "Mock email logged to server console (MOCK_MODE)";
        return res;
    }

    if (cfg.host.empty() || cfg.port <= 0) {
        res.message = "SMTP host and port must be configured";
        return res;
    }

    std::string from_addr = cfg.from_email.empty() ? cfg.username : cfg.from_email;
    if (from_addr.empty() || from_addr.find('@') == std::string::npos) {
        res.message = "SMTP sender email (from_email) must be configured";
        return res;
    }

    SmtpConn conn;
    std::string err;
    std::string resp;

    if (!conn.connect_tcp(cfg.host, cfg.port, err)) {
        res.message = err;
        return res;
    }

    if (cfg.security == "ssl") {
        if (!conn.upgrade_tls(cfg.host, err)) {
            res.message = err;
            return res;
        }
    }

    int code = 0;
    if (!conn.read_response(code, resp, err) || code != 220) {
        res.message = err.empty() ? ("Unexpected SMTP greeting: " + resp) : err;
        return res;
    }

    if (!conn.cmd("EHLO marrow-vpn.local", 200, 299, resp, err)) {
        res.message = err;
        return res;
    }

    if (cfg.security == "starttls") {
        if (!conn.cmd("STARTTLS", 220, 220, resp, err)) {
            res.message = err;
            return res;
        }
        if (!conn.upgrade_tls(cfg.host, err)) {
            res.message = err;
            return res;
        }
        if (!conn.cmd("EHLO marrow-vpn.local", 200, 299, resp, err)) {
            res.message = err;
            return res;
        }
    }

    if (!cfg.username.empty()) {
        if (!conn.cmd("AUTH LOGIN", 334, 334, resp, err)) {
            res.message = err;
            return res;
        }
        if (!conn.cmd(base64_encode(cfg.username), 334, 334, resp, err)) {
            res.message = err;
            return res;
        }
        if (!conn.cmd(base64_encode(cfg.password), 235, 235, resp, err)) {
            res.message = err;
            return res;
        }
    }

    std::string clean_from = sanitize_header(from_addr);
    std::string clean_to = sanitize_header(to_email);
    std::string clean_name = sanitize_header(cfg.from_name.empty() ? "Marrow:VPN" : cfg.from_name);
    std::string clean_subj = sanitize_header(subject);

    if (!conn.cmd("MAIL FROM:<" + clean_from + ">", 250, 250, resp, err)) {
        res.message = err;
        return res;
    }
    if (!conn.cmd("RCPT TO:<" + clean_to + ">", 250, 251, resp, err)) {
        res.message = err;
        return res;
    }
    if (!conn.cmd("DATA", 354, 354, resp, err)) {
        res.message = err;
        return res;
    }

    std::ostringstream msg;
    msg << "From: " << clean_name << " <" << clean_from << ">\r\n";
    msg << "To: <" << clean_to << ">\r\n";
    msg << "Subject: " << clean_subj << "\r\n";
    msg << "MIME-Version: 1.0\r\n";
    msg << "Content-Type: text/plain; charset=UTF-8\r\n";
    msg << "\r\n";
    msg << body_text << "\r\n.\r\n";

    if (!conn.send_raw(msg.str(), err)) {
        res.message = err;
        return res;
    }
    if (!conn.read_response(code, resp, err) || code != 250) {
        res.message = err.empty() ? ("SMTP rejected message: " + resp) : err;
        return res;
    }

    conn.cmd("QUIT", 200, 299, resp, err);
    res.ok = true;
    res.message = "Email sent via " + cfg.host;
    return res;
}

} // namespace awg
