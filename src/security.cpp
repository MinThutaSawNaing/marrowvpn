#include "security.hpp"
#include "crypto.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <iomanip>
#include <sstream>

namespace awg {

namespace {
double now_steady_seconds() {
    using namespace std::chrono;
    return duration<double>(steady_clock::now().time_since_epoch()).count();
}

std::string random_hex_token(size_t num_bytes) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(num_bytes * 2);
    for (size_t i = 0; i < num_bytes; ++i) {
        uint32_t b = crypto::random_range(0, 255);
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

std::string random_digits(size_t count) {
    std::string out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        out.push_back(static_cast<char>('0' + crypto::random_range(0, 9)));
    }
    return out;
}

bool constant_time_equal(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}
} // namespace

// ---------------- RateLimiter ----------------

void RateLimiter::prune_unlocked(int64_t now_unix) {
    if (now_unix - last_prune_ < 60 && buckets_.size() < 20000) return;
    last_prune_ = now_unix;
    for (auto it = buckets_.begin(); it != buckets_.end();) {
        if (now_unix - it->second.last_seen_unix > 300) {
            it = buckets_.erase(it);
        } else {
            ++it;
        }
    }
}

RateLimitResult RateLimiter::check(const std::string& client_ip, const std::string& tier, int max_requests, int window_seconds) {
    std::lock_guard<std::mutex> lock(mu_);
    const int64_t now_u = crypto::now_unix();
    const double now_s = now_steady_seconds();
    prune_unlocked(now_u);

    std::string key = tier + "|" + client_ip;
    double refill_rate = static_cast<double>(max_requests) / static_cast<double>(window_seconds);

    auto it = buckets_.find(key);
    if (it == buckets_.end()) {
        // Hard cap against memory-exhaustion floods
        if (buckets_.size() >= 50000) {
            buckets_.clear();
        }
        Bucket b;
        b.tokens = static_cast<double>(max_requests);
        b.last_refill = now_s;
        b.last_seen_unix = now_u;
        it = buckets_.emplace(std::move(key), b).first;
    }

    Bucket& b = it->second;
    double elapsed = std::max(0.0, now_s - b.last_refill);
    b.tokens = std::min(static_cast<double>(max_requests), b.tokens + elapsed * refill_rate);
    b.last_refill = now_s;
    b.last_seen_unix = now_u;

    RateLimitResult r;
    r.limit = max_requests;

    if (b.tokens >= 1.0) {
        b.tokens -= 1.0;
        r.allowed = true;
        r.remaining = static_cast<int>(std::floor(b.tokens));
        double secs_to_full = (static_cast<double>(max_requests) - b.tokens) / refill_rate;
        r.reset_unix = now_u + static_cast<int64_t>(std::ceil(secs_to_full));
        r.retry_after_sec = 0;
    } else {
        r.allowed = false;
        r.remaining = 0;
        double wait_sec = (1.0 - b.tokens) / refill_rate;
        r.retry_after_sec = std::max(1, static_cast<int>(std::ceil(wait_sec)));
        r.reset_unix = now_u + r.retry_after_sec;
    }
    return r;
}

// ---------------- CaptchaStore ----------------

void CaptchaStore::prune_unlocked(int64_t now_unix) {
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (it->second.expires_at <= now_unix) {
            it = entries_.erase(it);
        } else {
            ++it;
        }
    }
    if (entries_.size() > 10000) {
        entries_.clear();
    }
}

std::string CaptchaStore::render_svg(const std::string& digits) {
    std::ostringstream s;
    s << "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"176\" height=\"52\" viewBox=\"0 0 176 52\" role=\"img\" aria-label=\"5-digit verification code\">";
    s << "<rect width=\"176\" height=\"52\" rx=\"6\" fill=\"#F0F2ED\"/>";

    // Subtle Marrow-tinted interference curves
    const char* line_colors[] = {"#0097B2", "#52BE23", "#7ED957", "#CBD1C5"};
    for (int i = 0; i < 5; ++i) {
        int x1 = static_cast<int>(crypto::random_range(0, 35));
        int y1 = static_cast<int>(crypto::random_range(6, 46));
        int cx = static_cast<int>(crypto::random_range(50, 125));
        int cy = static_cast<int>(crypto::random_range(4, 48));
        int x2 = static_cast<int>(crypto::random_range(140, 176));
        int y2 = static_cast<int>(crypto::random_range(6, 46));
        s << "<path d=\"M" << x1 << " " << y1 << " Q" << cx << " " << cy << " " << x2 << " " << y2
          << "\" stroke=\"" << line_colors[i % 4] << "\" stroke-opacity=\"0.38\" stroke-width=\"1.4\" fill=\"none\"/>";
    }

    // Subtle dots
    for (int i = 0; i < 24; ++i) {
        int cx = static_cast<int>(crypto::random_range(6, 170));
        int cy = static_cast<int>(crypto::random_range(6, 46));
        s << "<circle cx=\"" << cx << "\" cy=\"" << cy << "\" r=\"1.1\" fill=\"#1D1D1D\" fill-opacity=\"0.16\"/>";
    }

    // 5 clearly legible Ink digits with slight jitter and rotation
    for (size_t i = 0; i < digits.size(); ++i) {
        int x = 22 + static_cast<int>(i) * 32 + static_cast<int>(crypto::random_range(0, 6)) - 3;
        int y = 34 + static_cast<int>(crypto::random_range(0, 8)) - 4;
        int rot = static_cast<int>(crypto::random_range(0, 26)) - 13;
        int fsize = 24 + static_cast<int>(crypto::random_range(0, 4));
        s << "<text x=\"" << x << "\" y=\"" << y << "\" font-family=\"monospace\" font-size=\"" << fsize
          << "\" font-weight=\"700\" fill=\"#1D1D1D\" transform=\"rotate(" << rot << " " << x << " " << y << ")\">"
          << digits[i] << "</text>";
    }
    s << "</svg>";
    return s.str();
}

CaptchaChallenge CaptchaStore::create_challenge() {
    std::lock_guard<std::mutex> lock(mu_);
    int64_t now = crypto::now_unix();
    prune_unlocked(now);

    std::string id = random_hex_token(16);
    std::string digits = random_digits(5);
    entries_[id] = Entry{digits, now + 300};

    CaptchaChallenge c;
    c.id = id;
    c.image_svg = render_svg(digits);
    c.expires_in = 300;
    return c;
}

bool CaptchaStore::verify_and_consume(const std::string& id, const std::string& code) {
    if (id.empty() || code.size() != 5) return false;
    std::lock_guard<std::mutex> lock(mu_);
    int64_t now = crypto::now_unix();
    auto it = entries_.find(id);
    if (it == entries_.end()) return false;

    Entry entry = it->second;
    // Always consume on attempt to prevent brute-force replay against a single captcha ID
    entries_.erase(it);
    if (entry.expires_at <= now) return false;
    return constant_time_equal(entry.code, code);
}

// ---------------- TwoFaStore ----------------

void TwoFaStore::prune_unlocked(int64_t now_unix) {
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (it->second.expires_at <= now_unix) {
            it = entries_.erase(it);
        } else {
            ++it;
        }
    }
    if (entries_.size() > 2000) {
        entries_.clear();
    }
}

TwoFaChallenge TwoFaStore::create_challenge(const std::string& username, const std::string& email) {
    std::lock_guard<std::mutex> lock(mu_);
    int64_t now = crypto::now_unix();
    prune_unlocked(now);

    TwoFaChallenge ch;
    ch.id = random_hex_token(20);
    ch.username = username;
    ch.email = email;
    ch.code = random_digits(6);
    ch.expires_at = now + 300;
    ch.attempts = 0;

    entries_[ch.id] = ch;
    return ch;
}

std::optional<TwoFaChallenge> TwoFaStore::refresh_challenge(const std::string& challenge_id) {
    std::lock_guard<std::mutex> lock(mu_);
    int64_t now = crypto::now_unix();
    auto it = entries_.find(challenge_id);
    if (it == entries_.end() || it->second.expires_at <= now) {
        if (it != entries_.end()) entries_.erase(it);
        return std::nullopt;
    }
    it->second.code = random_digits(6);
    it->second.expires_at = now + 300;
    it->second.attempts = 0;
    return it->second;
}

std::optional<std::string> TwoFaStore::verify_code(const std::string& challenge_id, const std::string& code, std::string& error_out) {
    std::lock_guard<std::mutex> lock(mu_);
    int64_t now = crypto::now_unix();
    auto it = entries_.find(challenge_id);
    if (it == entries_.end()) {
        error_out = "Verification session expired. Sign in again.";
        return std::nullopt;
    }
    if (it->second.expires_at <= now) {
        entries_.erase(it);
        error_out = "Verification code expired. Sign in again.";
        return std::nullopt;
    }
    if (it->second.attempts >= 5) {
        entries_.erase(it);
        error_out = "Too many failed verification attempts. Sign in again.";
        return std::nullopt;
    }
    it->second.attempts++;
    if (!constant_time_equal(it->second.code, code)) {
        int left = 5 - it->second.attempts;
        if (left <= 0) {
            entries_.erase(it);
            error_out = "Too many failed verification attempts. Sign in again.";
        } else {
            error_out = "Invalid 6-digit code (" + std::to_string(left) + " attempt(s) remaining).";
        }
        return std::nullopt;
    }

    std::string username = it->second.username;
    entries_.erase(it);
    return username;
}

std::string TwoFaStore::mask_email(const std::string& email) {
    auto at = email.find('@');
    if (at == std::string::npos || at == 0) return "***";
    if (at <= 2) return email.substr(0, 1) + "***" + email.substr(at);
    return email.substr(0, 2) + "***" + email.substr(at);
}

// ---------------- SecurityMiddleware ----------------

RateLimiter& SecurityMiddleware::limiter() {
    static RateLimiter instance;
    return instance;
}

std::string SecurityMiddleware::extract_client_ip(const crow::request& req) {
    std::string xff = req.get_header_value("X-Forwarded-For");
    if (!xff.empty()) {
        auto comma = xff.find(',');
        std::string first = (comma == std::string::npos) ? xff : xff.substr(0, comma);
        // trim whitespace
        size_t start = first.find_first_not_of(" \t");
        size_t end = first.find_last_not_of(" \t");
        if (start != std::string::npos && end != std::string::npos) {
            return first.substr(start, end - start + 1);
        }
    }
    std::string real_ip = req.get_header_value("X-Real-IP");
    if (!real_ip.empty()) return real_ip;
    return req.remote_ip_address.empty() ? "unknown" : req.remote_ip_address;
}

void SecurityMiddleware::before_handle(crow::request& req, crow::response& res, context& ctx) {
    if (req.method == crow::HTTPMethod::Options) return;

    if (req.url.rfind("/api/", 0) != 0) {
        ctx.is_api = false;
        return;
    }

    ctx.is_api = true;
    std::string ip = extract_client_ip(req);

    std::string tier = "api_read";
    int limit = 180;
    int window = 60;

    if (req.url == "/api/v1/auth/login" ||
        req.url == "/api/v1/auth/verify-2fa" ||
        req.url == "/api/v1/auth/resend-2fa") {
        tier = "auth_strict";
        limit = 10;
        window = 60;
    } else if (req.url == "/api/v1/auth/captcha") {
        tier = "auth_captcha";
        limit = 30;
        window = 60;
    } else if (req.url.rfind("/api/v1/redeem/", 0) == 0) {
        tier = "public_redeem";
        limit = 30;
        window = 60;
    } else if (req.method != crow::HTTPMethod::Get && req.method != crow::HTTPMethod::Head) {
        tier = "api_write";
        limit = 60;
        window = 60;
    }

    ctx.rl = limiter().check(ip, tier, limit, window);
    if (!ctx.rl.allowed) {
        crow::json::wvalue w;
        w["error"] = "Rate limit exceeded. Try again in " + std::to_string(ctx.rl.retry_after_sec) + " seconds.";
        w["retry_after"] = ctx.rl.retry_after_sec;
        res.code = 429;
        res.set_header("Content-Type", "application/json");
        res.set_header("Retry-After", std::to_string(ctx.rl.retry_after_sec));
        res.set_header("X-RateLimit-Limit", std::to_string(ctx.rl.limit));
        res.set_header("X-RateLimit-Remaining", "0");
        res.set_header("X-RateLimit-Reset", std::to_string(ctx.rl.reset_unix));
        res.body = w.dump();
        res.end();
    }
}

void SecurityMiddleware::after_handle(crow::request& /*req*/, crow::response& res, context& ctx) {
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("Referrer-Policy", "no-referrer");
    res.set_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

    if (ctx.is_api) {
        res.set_header("Cache-Control", "no-store");
        if (ctx.rl.limit > 0) {
            res.set_header("X-RateLimit-Limit", std::to_string(ctx.rl.limit));
            res.set_header("X-RateLimit-Remaining", std::to_string(ctx.rl.remaining));
            res.set_header("X-RateLimit-Reset", std::to_string(ctx.rl.reset_unix));
        }
    }
}

} // namespace awg
