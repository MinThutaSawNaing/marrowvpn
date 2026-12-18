#pragma once

#include <crow.h>

#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace awg {

struct RateLimitResult {
    bool allowed = true;
    int limit = 0;
    int remaining = 0;
    int64_t reset_unix = 0;
    int retry_after_sec = 0;
};

class RateLimiter {
public:
    RateLimitResult check(const std::string& client_ip, const std::string& tier, int max_requests, int window_seconds);

private:
    struct Bucket {
        double tokens = 0.0;
        double last_refill = 0.0;
        int64_t last_seen_unix = 0;
    };

    void prune_unlocked(int64_t now_unix);

    std::mutex mu_;
    std::unordered_map<std::string, Bucket> buckets_;
    int64_t last_prune_ = 0;
};

struct CaptchaChallenge {
    std::string id;
    std::string image_svg;
    int expires_in = 300;
};

class CaptchaStore {
public:
    CaptchaChallenge create_challenge();
    bool verify_and_consume(const std::string& id, const std::string& code);

private:
    struct Entry {
        std::string code;
        int64_t expires_at = 0;
    };

    void prune_unlocked(int64_t now_unix);
    static std::string render_svg(const std::string& digits);

    std::mutex mu_;
    std::unordered_map<std::string, Entry> entries_;
};

struct TwoFaChallenge {
    std::string id;
    std::string username;
    std::string email;
    std::string code;
    int64_t expires_at = 0;
    int attempts = 0;
};

class TwoFaStore {
public:
    TwoFaChallenge create_challenge(const std::string& username, const std::string& email);
    std::optional<TwoFaChallenge> refresh_challenge(const std::string& challenge_id);

    // Returns username on success; empty optional on invalid/expired/locked.
    std::optional<std::string> verify_code(const std::string& challenge_id, const std::string& code, std::string& error_out);

    static std::string mask_email(const std::string& email);

private:
    void prune_unlocked(int64_t now_unix);

    std::mutex mu_;
    std::unordered_map<std::string, TwoFaChallenge> entries_;
};

// Crow middleware: applies tiered per-IP rate limiting to all /api/* routes and security headers to all responses.
struct SecurityMiddleware {
    struct context {
        RateLimitResult rl;
        bool is_api = false;
    };

    static RateLimiter& limiter();
    static std::string extract_client_ip(const crow::request& req);

    void before_handle(crow::request& req, crow::response& res, context& ctx);
    void after_handle(crow::request& req, crow::response& res, context& ctx);
};

} // namespace awg
