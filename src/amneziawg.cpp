#include "amneziawg.hpp"
#include "crypto.hpp"

#ifndef _WIN32
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

namespace awg {

CmdResult run_exec(const std::vector<std::string>& args) {
    CmdResult res;
    if (args.empty()) return res;
#ifdef _WIN32
    res.exit_code = -1;
    res.output = "Direct Linux awg execution is disabled on Windows (use MOCK_MODE=true or deploy via Docker/Linux)";
    return res;
#else
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        res.output = "pipe() failed";
        return res;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        res.output = "fork() failed";
        return res;
    }

    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);

        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);

        execvp(argv[0], argv.data());
        _exit(127);
    }

    close(pipefd[1]);
    char buf[4096];
    ssize_t n = 0;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
        res.output.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else {
        res.exit_code = -1;
    }
    return res;
#endif
}

namespace {
uint32_t rand_u32_range(uint32_t min_val, uint32_t max_val) {
    return crypto::random_range(min_val, max_val);
}
} // namespace

AmneziaWgEngine::AmneziaWgEngine(Database& db, bool mock_mode)
    : db_(db), mock_mode_(mock_mode) {}

AmneziaWgEngine::~AmneziaWgEngine() {
    stop_enforcer();
}

void AmneziaWgEngine::randomize_obfuscation(ServerSettings& s) {
    s.jc = static_cast<int>(rand_u32_range(3, 8));
    s.jmin = static_cast<int>(rand_u32_range(20, 60));
    s.jmax = static_cast<int>(rand_u32_range(static_cast<uint32_t>(s.jmin + 20), 250));
    s.s1 = static_cast<int>(rand_u32_range(15, 110));
    // Ensure S1 + 56 != S2 (WireGuard packet size collision avoidance)
    do {
        s.s2 = static_cast<int>(rand_u32_range(15, 110));
    } while (s.s1 + 56 == s.s2);
    s.s3 = static_cast<int>(rand_u32_range(10, 64));
    s.s4 = static_cast<int>(rand_u32_range(8, 32));

    // AmneziaWG 2.0 non-overlapping 32-bit header ranges
    auto make_range = [](uint32_t base) {
        uint32_t start = base + rand_u32_range(1000, 10000000);
        uint32_t end = start + rand_u32_range(5000000, 40000000);
        return std::to_string(start) + "-" + std::to_string(end);
    };
    s.h1 = make_range(100000000U);
    s.h2 = make_range(500000000U);
    s.h3 = make_range(900000000U);
    s.h4 = make_range(1300000000U);
}

std::string AmneziaWgEngine::generate_server_config(const ServerSettings& s, const std::vector<VpnKey>& active_keys) const {
    auto slash = s.subnet.find('/');
    std::string prefix = (slash != std::string::npos) ? s.subnet.substr(slash + 1) : "24";

    std::ostringstream oss;
    oss << "[Interface]\n";
    oss << "PrivateKey = " << s.server_private_key << "\n";
    oss << "Address = " << s.server_ip << "/" << prefix << "\n";
    oss << "ListenPort = " << s.listen_port << "\n";
    oss << "MTU = " << s.mtu << "\n";
    oss << "Jc = " << s.jc << "\n";
    oss << "Jmin = " << s.jmin << "\n";
    oss << "Jmax = " << s.jmax << "\n";
    oss << "S1 = " << s.s1 << "\n";
    oss << "S2 = " << s.s2 << "\n";
    oss << "S3 = " << s.s3 << "\n";
    oss << "S4 = " << s.s4 << "\n";
    oss << "H1 = " << s.h1 << "\n";
    oss << "H2 = " << s.h2 << "\n";
    oss << "H3 = " << s.h3 << "\n";
    oss << "H4 = " << s.h4 << "\n";
    if (!s.i1.empty()) oss << "I1 = " << s.i1 << "\n";
    if (!s.i2.empty()) oss << "I2 = " << s.i2 << "\n";
    if (!s.i3.empty()) oss << "I3 = " << s.i3 << "\n";
    if (!s.i4.empty()) oss << "I4 = " << s.i4 << "\n";
    if (!s.i5.empty()) oss << "I5 = " << s.i5 << "\n";

    oss << "PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; "
           "iptables -t nat -A POSTROUTING -s " << s.subnet << " -j MASQUERADE\n";
    oss << "PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; "
           "iptables -t nat -D POSTROUTING -s " << s.subnet << " -j MASQUERADE\n";

    for (const auto& k : active_keys) {
        oss << "\n# Key #" << k.id << " (" << k.license_code << ") - " << k.name << "\n";
        oss << "[Peer]\n";
        oss << "PublicKey = " << k.public_key << "\n";
        if (!k.preshared_key.empty()) {
            oss << "PresharedKey = " << k.preshared_key << "\n";
        }
        oss << "AllowedIPs = " << k.allocated_ip << "/32\n";
    }
    return oss.str();
}

std::string AmneziaWgEngine::generate_client_config(const ServerSettings& s, const VpnKey& key) const {
    std::ostringstream oss;
    oss << "[Interface]\n";
    oss << "PrivateKey = " << key.private_key << "\n";
    oss << "Address = " << key.allocated_ip << "/32\n";
    oss << "DNS = " << s.dns << "\n";
    oss << "MTU = " << s.mtu << "\n";
    oss << "Jc = " << s.jc << "\n";
    oss << "Jmin = " << s.jmin << "\n";
    oss << "Jmax = " << s.jmax << "\n";
    oss << "S1 = " << s.s1 << "\n";
    oss << "S2 = " << s.s2 << "\n";
    oss << "S3 = " << s.s3 << "\n";
    oss << "S4 = " << s.s4 << "\n";
    oss << "H1 = " << s.h1 << "\n";
    oss << "H2 = " << s.h2 << "\n";
    oss << "H3 = " << s.h3 << "\n";
    oss << "H4 = " << s.h4 << "\n";
    if (!s.i1.empty()) oss << "I1 = " << s.i1 << "\n";
    if (!s.i2.empty()) oss << "I2 = " << s.i2 << "\n";
    if (!s.i3.empty()) oss << "I3 = " << s.i3 << "\n";
    if (!s.i4.empty()) oss << "I4 = " << s.i4 << "\n";
    if (!s.i5.empty()) oss << "I5 = " << s.i5 << "\n";
    oss << "\n[Peer]\n";
    oss << "PublicKey = " << s.server_public_key << "\n";
    if (!key.preshared_key.empty()) {
        oss << "PresharedKey = " << key.preshared_key << "\n";
    }
    oss << "Endpoint = " << s.endpoint << ":" << s.listen_port << "\n";
    oss << "AllowedIPs = 0.0.0.0/0, ::/0\n";
    oss << "PersistentKeepalive = 25\n";
    return oss.str();
}

bool AmneziaWgEngine::write_server_config_file(const ServerSettings& s, const std::vector<VpnKey>& active_keys) {
    if (mock_mode_) return true;
    std::string dir = "/etc/amnezia/amneziawg";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    std::string conf_path = dir + "/" + s.interface_name + ".conf";

    std::ofstream ofs(conf_path, std::ios::trunc);
    if (!ofs) {
        std::cerr << "[AWG] Failed to write config: " << conf_path << "\n";
        return false;
    }
    ofs << generate_server_config(s, active_keys);
    ofs.close();
#ifndef _WIN32
    chmod(conf_path.c_str(), 0600);
#endif
    return true;
}

bool AmneziaWgEngine::is_interface_up() {
    if (mock_mode_) return true;
    auto s = db_.get_settings();
    auto res = run_exec({"awg", "show", s.interface_name});
    return res.exit_code == 0;
}

bool AmneziaWgEngine::start_interface() {
    std::lock_guard<std::mutex> lock(iface_mu_);
    auto s = db_.get_settings();
    auto keys = db_.list_active_keys();
    write_server_config_file(s, keys);

    if (mock_mode_) {
        std::cout << "[AWG] MOCK_MODE active - skipping interface bring-up (" << s.interface_name << ")\n";
        return true;
    }

    // Ensure userspace amneziawg-go implementation is used by awg-quick when kernel module isn't loaded
#ifndef _WIN32
    setenv("WG_QUICK_USERSPACE_IMPLEMENTATION", "amneziawg-go", 1);
#endif

    if (run_exec({"awg", "show", s.interface_name}).exit_code == 0) {
        sync_bandwidth_limits_unlocked(s, keys);
        return true;
    }

    auto res = run_exec({"awg-quick", "up", s.interface_name});
    if (res.exit_code != 0) {
        std::cerr << "[AWG] awg-quick up failed: " << res.output << "\n";
        return false;
    }
    sync_bandwidth_limits_unlocked(s, keys);
    std::cout << "[AWG] Interface " << s.interface_name << " is UP with " << keys.size() << " active peers.\n";
    return true;
}

bool AmneziaWgEngine::restart_interface() {
    std::lock_guard<std::mutex> lock(iface_mu_);
    auto s = db_.get_settings();
    auto keys = db_.list_active_keys();
    write_server_config_file(s, keys);

    if (mock_mode_) {
        std::cout << "[AWG] MOCK_MODE - simulated restart of " << s.interface_name << "\n";
        return true;
    }

#ifndef _WIN32
    setenv("WG_QUICK_USERSPACE_IMPLEMENTATION", "amneziawg-go", 1);
#endif
    run_exec({"awg-quick", "down", s.interface_name});
    auto res = run_exec({"awg-quick", "up", s.interface_name});
    if (res.exit_code != 0) {
        std::cerr << "[AWG] Restart failed: " << res.output << "\n";
        return false;
    }
    sync_bandwidth_limits_unlocked(s, keys);
    std::cout << "[AWG] Interface " << s.interface_name << " restarted with " << keys.size() << " active peers.\n";
    return true;
}

bool AmneziaWgEngine::add_peer_live(const VpnKey& key) {
    std::lock_guard<std::mutex> lock(iface_mu_);
    auto s = db_.get_settings();
    auto active = db_.list_active_keys();
    write_server_config_file(s, active);

    if (mock_mode_) return true;

    std::string psk_file = "/tmp/awg_psk_" + std::to_string(key.id);
    if (!key.preshared_key.empty()) {
        std::ofstream ofs(psk_file, std::ios::trunc);
        ofs << key.preshared_key << "\n";
        ofs.close();
#ifndef _WIN32
        chmod(psk_file.c_str(), 0600);
#endif
    }

    std::vector<std::string> cmd = {"awg", "set", s.interface_name, "peer", key.public_key};
    if (!key.preshared_key.empty()) {
        cmd.push_back("preshared-key");
        cmd.push_back(psk_file);
    }
    cmd.push_back("allowed-ips");
    cmd.push_back(key.allocated_ip + "/32");

    auto res = run_exec(cmd);
    if (!key.preshared_key.empty()) std::remove(psk_file.c_str());

    if (res.exit_code != 0) {
        std::cerr << "[AWG] add_peer_live failed: " << res.output << "\n";
        return false;
    }
    sync_bandwidth_limits_unlocked(s, active);
    return true;
}

bool AmneziaWgEngine::remove_peer_live(const std::string& public_key) {
    std::lock_guard<std::mutex> lock(iface_mu_);
    auto s = db_.get_settings();
    auto active = db_.list_active_keys();
    write_server_config_file(s, active);

    if (mock_mode_) return true;

    auto res = run_exec({"awg", "set", s.interface_name, "peer", public_key, "remove"});
    if (res.exit_code != 0) {
        std::cerr << "[AWG] remove_peer_live failed: " << res.output << "\n";
        return false;
    }
    sync_bandwidth_limits_unlocked(s, active);
    return true;
}

bool AmneziaWgEngine::sync_bandwidth_limits() {
    std::lock_guard<std::mutex> lock(iface_mu_);
    auto s = db_.get_settings();
    auto active = db_.list_active_keys();
    return sync_bandwidth_limits_unlocked(s, active);
}

bool AmneziaWgEngine::sync_bandwidth_limits_unlocked(const ServerSettings& s, const std::vector<VpnKey>& active_keys) {
    if (mock_mode_) {
        std::cout << "[AWG] MOCK_MODE - synced bandwidth rules for " << active_keys.size() << " active peer(s)\n";
        return true;
    }

    const std::string& iface = s.interface_name;
    // Clear existing root & ingress qdiscs (ignore errors if none exist)
    run_exec({"tc", "qdisc", "del", "dev", iface, "root"});
    run_exec({"tc", "qdisc", "del", "dev", iface, "ingress"});

    bool any_download = false;
    bool any_upload = false;
    for (const auto& k : active_keys) {
        if (k.download_limit_kbps > 0) any_download = true;
        if (k.upload_limit_kbps > 0) any_upload = true;
    }

    if (any_download) {
        // Egress on tunnel interface = client download speed
        run_exec({"tc", "qdisc", "add", "dev", iface, "root", "handle", "1:", "htb", "default", "1"});
        run_exec({"tc", "class", "add", "dev", iface, "parent", "1:", "classid", "1:1", "htb", "rate", "10gbit", "ceil", "10gbit"});

        int class_num = 10;
        for (const auto& k : active_keys) {
            if (k.download_limit_kbps <= 0 || k.allocated_ip.empty()) continue;
            std::string class_id = "1:" + std::to_string(class_num++);
            std::string rate = std::to_string(k.download_limit_kbps) + "kbit";
            run_exec({"tc", "class", "add", "dev", iface, "parent", "1:1", "classid", class_id, "htb", "rate", rate, "ceil", rate});
            run_exec({"tc", "filter", "add", "dev", iface, "protocol", "ip", "parent", "1:0", "prio", "1",
                      "u32", "match", "ip", "dst", k.allocated_ip + "/32", "flowid", class_id});
        }
    }

    if (any_upload) {
        // Ingress on tunnel interface = client upload speed
        run_exec({"tc", "qdisc", "add", "dev", iface, "handle", "ffff:", "ingress"});
        for (const auto& k : active_keys) {
            if (k.upload_limit_kbps <= 0 || k.allocated_ip.empty()) continue;
            std::string rate = std::to_string(k.upload_limit_kbps) + "kbit";
            int burst_kb = std::max(16, k.upload_limit_kbps / 64);
            std::string burst = std::to_string(burst_kb) + "k";
            run_exec({"tc", "filter", "add", "dev", iface, "parent", "ffff:", "protocol", "ip", "prio", "1",
                      "u32", "match", "ip", "src", k.allocated_ip + "/32",
                      "police", "rate", rate, "burst", burst, "drop", "flowid", ":1"});
        }
    }
    return true;
}

std::vector<PeerRuntimeStats> AmneziaWgEngine::poll_runtime_stats() {
    std::vector<PeerRuntimeStats> out;
    if (mock_mode_) return out;

    auto s = db_.get_settings();
    auto res = run_exec({"awg", "show", s.interface_name, "dump"});
    if (res.exit_code != 0) return out;

    std::istringstream iss(res.output);
    std::string line;
    bool first = true;
    while (std::getline(iss, line)) {
        if (first) {
            first = false; // First line is the interface itself
            continue;
        }
        if (line.empty()) continue;

        // Tab-separated: public_key, preshared_key, endpoint, allowed_ips, latest_handshake, rx, tx, keepalive
        std::vector<std::string> cols;
        std::istringstream ls(line);
        std::string col;
        while (std::getline(ls, col, '\t')) cols.push_back(col);
        if (cols.size() < 7) continue;

        PeerRuntimeStats st;
        st.public_key = cols[0];
        st.endpoint = (cols[2] == "(none)") ? "" : cols[2];
        try {
            st.latest_handshake = std::stoll(cols[4]);
            st.rx_bytes = std::stoll(cols[5]);
            st.tx_bytes = std::stoll(cols[6]);
        } catch (...) {
            continue;
        }
        out.push_back(std::move(st));
    }
    return out;
}

void AmneziaWgEngine::start_enforcer() {
    if (running_.exchange(true)) return;
    enforcer_thread_ = std::thread([this]() { enforcer_loop(); });
}

void AmneziaWgEngine::stop_enforcer() {
    if (!running_.exchange(false)) return;
    if (enforcer_thread_.joinable()) enforcer_thread_.join();
}

void AmneziaWgEngine::enforcer_loop() {
    while (running_.load()) {
        try {
            auto stats = poll_runtime_stats();
            if (!stats.empty()) {
                db_.apply_runtime_stats(stats);
            }

            int64_t now = crypto::now_unix();
            auto expired_or_capped = db_.find_keys_to_enforce(now);
            for (const auto& k : expired_or_capped) {
                bool is_expired = (k.expires_at > 0 && k.expires_at <= now);
                std::string new_status = is_expired ? "expired" : "quota_exceeded";
                db_.update_key_status(k.id, new_status);
                remove_peer_live(k.public_key);
                db_.add_audit_log("enforcer", "key_" + new_status,
                                  "Auto-disabled key " + k.license_code + " (" + k.name + ")");
            }
        } catch (const std::exception& ex) {
            std::cerr << "[Enforcer] Error: " << ex.what() << "\n";
        }

        for (int i = 0; i < 15 && running_.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
}

} // namespace awg
