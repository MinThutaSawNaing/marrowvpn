#include "api.hpp"
#include "crypto.hpp"
#include "smtp.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>

namespace awg {

namespace {

struct AuthContext {
    bool authenticated = false;
    bool is_admin = false;
    std::string actor;
};

AuthContext authenticate(const crow::request& req, const AppConfig& cfg, Database& db) {
    AuthContext ctx;
    std::string auth_hdr = req.get_header_value("Authorization");
    if (auth_hdr.rfind("Bearer ", 0) == 0) {
        std::string token = auth_hdr.substr(7);
        auto user = crypto::verify_jwt(token, cfg.jwt_secret);
        if (user.has_value()) {
            ctx.authenticated = true;
            ctx.is_admin = true;
            ctx.actor = "admin:" + *user;
            return ctx;
        }
    }

    std::string api_key = req.get_header_value("X-API-Key");
    if (!api_key.empty()) {
        auto key = db.authenticate_api_key(api_key);
        if (key.has_value()) {
            ctx.authenticated = true;
            ctx.is_admin = false;
            ctx.actor = "apikey:" + key->name;
            return ctx;
        }
    }
    return ctx;
}

crow::response json_error(int code, const std::string& msg) {
    crow::json::wvalue w;
    w["error"] = msg;
    crow::response r(code, w);
    r.set_header("Content-Type", "application/json");
    return r;
}

crow::json::wvalue plan_to_json(const Plan& p) {
    crow::json::wvalue w;
    w["id"] = p.id;
    w["name"] = p.name;
    w["description"] = p.description;
    w["duration_days"] = p.duration_days;
    w["data_limit_bytes"] = p.data_limit_bytes;
    w["data_limit_gb"] = static_cast<double>(p.data_limit_bytes) / (1024.0 * 1024.0 * 1024.0);
    w["download_limit_kbps"] = p.download_limit_kbps;
    w["upload_limit_kbps"] = p.upload_limit_kbps;
    w["download_limit_mbps"] = static_cast<double>(p.download_limit_kbps) / 1000.0;
    w["upload_limit_mbps"] = static_cast<double>(p.upload_limit_kbps) / 1000.0;
    w["price_usd"] = p.price_usd;
    w["price"] = p.price_usd;
    w["currency"] = p.currency.empty() ? "USD" : p.currency;
    w["active"] = p.active;
    w["created_at"] = p.created_at;
    return w;
}

crow::json::wvalue key_to_json(const VpnKey& k, bool include_config = false, const std::string& config_text = "") {
    crow::json::wvalue w;
    w["id"] = k.id;
    w["license_code"] = k.license_code;
    w["name"] = k.name;
    w["order_id"] = k.order_id;
    w["plan_id"] = k.plan_id;
    w["public_key"] = k.public_key;
    w["allocated_ip"] = k.allocated_ip;
    w["status"] = k.status;
    w["created_at"] = k.created_at;
    w["expires_at"] = k.expires_at;
    w["data_limit_bytes"] = k.data_limit_bytes;
    w["download_limit_kbps"] = k.download_limit_kbps;
    w["upload_limit_kbps"] = k.upload_limit_kbps;
    w["download_limit_mbps"] = static_cast<double>(k.download_limit_kbps) / 1000.0;
    w["upload_limit_mbps"] = static_cast<double>(k.upload_limit_kbps) / 1000.0;
    w["rx_bytes"] = k.rx_bytes;
    w["tx_bytes"] = k.tx_bytes;
    w["total_bytes"] = k.rx_bytes + k.tx_bytes;
    w["last_handshake"] = k.last_handshake;
    w["last_endpoint"] = k.last_endpoint;
    w["online"] = (k.status == "active" && k.last_handshake >= (crypto::now_unix() - 180));
    if (include_config) {
        w["config"] = config_text;
    }
    return w;
}

crow::json::wvalue settings_to_json(const ServerSettings& s) {
    crow::json::wvalue w;
    w["interface_name"] = s.interface_name;
    w["endpoint"] = s.endpoint;
    w["listen_port"] = s.listen_port;
    w["server_ip"] = s.server_ip;
    w["subnet"] = s.subnet;
    w["dns"] = s.dns;
    w["mtu"] = s.mtu;
    w["server_public_key"] = s.server_public_key;
    w["jc"] = s.jc;
    w["jmin"] = s.jmin;
    w["jmax"] = s.jmax;
    w["s1"] = s.s1;
    w["s2"] = s.s2;
    w["s3"] = s.s3;
    w["s4"] = s.s4;
    w["h1"] = s.h1;
    w["h2"] = s.h2;
    w["h3"] = s.h3;
    w["h4"] = s.h4;
    w["i1"] = s.i1;
    w["i2"] = s.i2;
    w["i3"] = s.i3;
    w["i4"] = s.i4;
    w["i5"] = s.i5;
    return w;
}

crow::json::wvalue updater_to_json(const AmneziaWgVersionStatus& st) {
    crow::json::wvalue w;
    w["installed_go_version"] = st.installed_go_version;
    w["installed_tools_version"] = st.installed_tools_version;
    w["latest_go_version"] = st.latest_go_version;
    w["latest_tools_version"] = st.latest_tools_version;
    w["update_available"] = st.update_available;
    w["updating"] = st.updating;
    w["last_status"] = st.last_status;
    w["last_checked_at"] = st.last_checked_at;
    w["last_updated_at"] = st.last_updated_at;
    w["log"] = st.log;
    return w;
}

crow::json::wvalue smtp_to_json(const SmtpSettings& s) {
    crow::json::wvalue w;
    w["host"] = s.host;
    w["port"] = s.port;
    w["username"] = s.username;
    w["password_set"] = !s.password.empty();
    w["from_email"] = s.from_email;
    w["from_name"] = s.from_name;
    w["security"] = s.security;
    w["twofa_enabled"] = s.twofa_enabled;
    w["admin_email"] = s.admin_email;
    return w;
}

template <typename T>
crow::json::wvalue pagination_to_json(const PagedResult<T>& pr) {
    crow::json::wvalue p;
    p["page"] = pr.page;
    p["page_size"] = pr.page_size;
    p["total"] = pr.total;
    p["total_pages"] = pr.total_pages;
    p["has_prev"] = pr.page > 1;
    p["has_next"] = pr.page < pr.total_pages;
    return p;
}

int parse_int_param(const crow::request& req, const char* name, int fallback, int min_v, int max_v) {
    const char* raw = req.url_params.get(name);
    if (!raw || !*raw) return fallback;
    try {
        return std::clamp(std::stoi(raw), min_v, max_v);
    } catch (...) {
        return fallback;
    }
}

int64_t parse_i64_param(const crow::request& req, const char* name, int64_t fallback) {
    const char* raw = req.url_params.get(name);
    if (!raw || !*raw) return fallback;
    try {
        return std::max<int64_t>(0, std::stoll(raw));
    } catch (...) {
        return fallback;
    }
}

crow::response serve_static_file(const std::string& full_path, const std::string& content_type) {
    std::ifstream ifs(full_path, std::ios::binary);
    if (!ifs) return crow::response(404, "Not Found");
    std::ostringstream oss;
    oss << ifs.rdbuf();
    crow::response r(200, oss.str());
    r.set_header("Content-Type", content_type);
    return r;
}

} // namespace

void register_routes(
    CrowApp& app,
    const AppConfig& cfg,
    Database& db,
    AmneziaWgEngine& engine,
    AmneziaWgUpdater& updater) {

    auto captcha_store = std::make_shared<CaptchaStore>();
    auto twofa_store = std::make_shared<TwoFaStore>();

    // ---- Static Frontend Routes ----
    CROW_ROUTE(app, "/")([&cfg]() {
        return serve_static_file(cfg.web_root + "/index.html", "text/html; charset=utf-8");
    });

    CROW_ROUTE(app, "/portal")([&cfg]() {
        return serve_static_file(cfg.web_root + "/portal.html", "text/html; charset=utf-8");
    });

    CROW_ROUTE(app, "/assets/<string>")([&cfg](const std::string& filename) {
        if (filename.find("..") != std::string::npos || filename.find('/') != std::string::npos ||
            filename.find('\\') != std::string::npos) {
            return crow::response(400, "Invalid path");
        }
        std::string ct = "application/octet-stream";
        if (filename.ends_with(".js")) ct = "application/javascript; charset=utf-8";
        else if (filename.ends_with(".css")) ct = "text/css; charset=utf-8";
        else if (filename.ends_with(".svg")) ct = "image/svg+xml";
        else if (filename.ends_with(".html")) ct = "text/html; charset=utf-8";
        return serve_static_file(cfg.web_root + "/" + filename, ct);
    });

    // ---- Health ----
    CROW_ROUTE(app, "/api/v1/health")([&cfg, &engine]() {
        crow::json::wvalue w;
        w["status"] = "ok";
        w["interface_up"] = engine.is_interface_up();
        w["mock_mode"] = cfg.mock_mode;
        w["time"] = crypto::now_unix();
        return crow::response(200, w);
    });

    // ---- Auth (5-Digit Captcha + Optional Email 2FA via SMTP) ----
    CROW_ROUTE(app, "/api/v1/auth/captcha")([captcha_store]() {
        auto ch = captcha_store->create_challenge();
        crow::json::wvalue w;
        w["captcha_id"] = ch.id;
        w["image_svg"] = ch.image_svg;
        w["expires_in"] = ch.expires_in;
        return crow::response(200, w);
    });

    CROW_ROUTE(app, "/api/v1/auth/login").methods(crow::HTTPMethod::POST)(
        [&cfg, &db, captcha_store, twofa_store](const crow::request& req) {
            auto body = crow::json::load(req.body);
            if (!body || !body.has("username") || !body.has("password")) {
                return json_error(400, "username and password are required");
            }
            if (!body.has("captcha_id") || !body.has("captcha_code")) {
                return json_error(400, "5-digit captcha verification is required");
            }

            std::string captcha_id = std::string(body["captcha_id"].s());
            std::string captcha_code = std::string(body["captcha_code"].s());
            if (!captcha_store->verify_and_consume(captcha_id, captcha_code)) {
                return json_error(400, "Invalid or expired 5-digit captcha");
            }

            std::string user = std::string(body["username"].s());
            std::string pass = std::string(body["password"].s());
            if (!db.verify_admin(user, pass)) {
                db.add_audit_log("ip:" + SecurityMiddleware::extract_client_ip(req), "login_failed", "Failed login for " + user);
                return json_error(401, "Invalid credentials");
            }

            auto smtp = db.get_smtp_settings();
            if (smtp.twofa_enabled && !smtp.admin_email.empty()) {
                auto ch = twofa_store->create_challenge(user, smtp.admin_email);
                std::string email_body =
                    "Marrow:VPN sign-in verification code: " + ch.code + "\n\n"
                    "This code expires in 5 minutes. If you did not attempt to sign in, rotate your admin password immediately.";
                auto sent = SmtpClient::send_email(smtp, ch.email, "Marrow:VPN Verification Code: " + ch.code, email_body, cfg.mock_mode);
                if (!sent.ok) {
                    db.add_audit_log("admin:" + user, "2fa_send_failed", sent.message);
                    return json_error(502, "Failed to send 2FA email: " + sent.message);
                }

                db.add_audit_log("admin:" + user, "2fa_sent", "Verification code sent to " + TwoFaStore::mask_email(ch.email));
                crow::json::wvalue w;
                w["requires_2fa"] = true;
                w["challenge_id"] = ch.id;
                w["masked_email"] = TwoFaStore::mask_email(ch.email);
                w["expires_in"] = 300;
                return crow::response(200, w);
            }

            std::string token = crypto::create_jwt(user, cfg.jwt_secret, 86400);
            db.add_audit_log("admin:" + user, "login", "Admin signed in");
            crow::json::wvalue w;
            w["requires_2fa"] = false;
            w["token"] = token;
            w["username"] = user;
            return crow::response(200, w);
        });

    CROW_ROUTE(app, "/api/v1/auth/verify-2fa").methods(crow::HTTPMethod::POST)(
        [&cfg, &db, twofa_store](const crow::request& req) {
            auto body = crow::json::load(req.body);
            if (!body || !body.has("challenge_id") || !body.has("code")) {
                return json_error(400, "challenge_id and 6-digit code are required");
            }
            std::string cid = std::string(body["challenge_id"].s());
            std::string code = std::string(body["code"].s());
            std::string err;
            auto user = twofa_store->verify_code(cid, code, err);
            if (!user.has_value()) {
                return json_error(401, err);
            }
            std::string token = crypto::create_jwt(*user, cfg.jwt_secret, 86400);
            db.add_audit_log("admin:" + *user, "login_2fa", "Admin completed email 2FA sign in");
            crow::json::wvalue w;
            w["token"] = token;
            w["username"] = *user;
            return crow::response(200, w);
        });

    CROW_ROUTE(app, "/api/v1/auth/resend-2fa").methods(crow::HTTPMethod::POST)(
        [&cfg, &db, twofa_store](const crow::request& req) {
            auto body = crow::json::load(req.body);
            if (!body || !body.has("challenge_id")) {
                return json_error(400, "challenge_id is required");
            }
            std::string cid = std::string(body["challenge_id"].s());
            auto ch = twofa_store->refresh_challenge(cid);
            if (!ch.has_value()) {
                return json_error(401, "Verification session expired. Sign in again.");
            }
            auto smtp = db.get_smtp_settings();
            std::string email_body =
                "Marrow:VPN sign-in verification code: " + ch->code + "\n\n"
                "This code expires in 5 minutes.";
            auto sent = SmtpClient::send_email(smtp, ch->email, "Marrow:VPN Verification Code: " + ch->code, email_body, cfg.mock_mode);
            if (!sent.ok) {
                return json_error(502, "Failed to resend 2FA email: " + sent.message);
            }
            crow::json::wvalue w;
            w["ok"] = true;
            w["masked_email"] = TwoFaStore::mask_email(ch->email);
            w["expires_in"] = 300;
            return crow::response(200, w);
        });

    CROW_ROUTE(app, "/api/v1/auth/password").methods(crow::HTTPMethod::POST)([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        auto body = crow::json::load(req.body);
        if (!body || !body.has("current_password") || !body.has("new_password")) {
            return json_error(400, "current_password and new_password required");
        }
        std::string username = auth.actor.substr(6); // strip "admin:"
        if (!db.verify_admin(username, std::string(body["current_password"].s()))) {
            return json_error(401, "Current password is incorrect");
        }
        std::string new_pw = std::string(body["new_password"].s());
        if (new_pw.size() < 8) return json_error(400, "New password must be at least 8 characters");
        db.update_admin_password(username, new_pw);
        db.add_audit_log(auth.actor, "password_changed", "Admin password updated");
        crow::json::wvalue w;
        w["ok"] = true;
        return crow::response(200, w);
    });

    // ---- Public Customer Key Redemption ----
    CROW_ROUTE(app, "/api/v1/redeem/<string>")([&db, &engine](const std::string& license_code) {
        auto key = db.get_key_by_license(license_code);
        if (!key.has_value()) return json_error(404, "License key not found");
        auto s = db.get_settings();
        bool active = (key->status == "active");
        std::string conf = active ? engine.generate_client_config(s, *key) : "";
        return crow::response(200, key_to_json(*key, active, conf));
    });

    CROW_ROUTE(app, "/api/v1/redeem/<string>/download")([&db, &engine](const std::string& license_code) {
        auto key = db.get_key_by_license(license_code);
        if (!key.has_value()) return json_error(404, "License key not found");
        if (key->status != "active") return json_error(403, "Key is not active (" + key->status + ")");
        auto s = db.get_settings();
        std::string conf = engine.generate_client_config(s, *key);
        crow::response r(200, conf);
        r.set_header("Content-Type", "text/plain; charset=utf-8");
        r.set_header("Content-Disposition", "attachment; filename=\"amneziawg-" + key->license_code + ".conf\"");
        return r;
    });

    // ---- Dashboard (Admin) ----
    CROW_ROUTE(app, "/api/v1/dashboard")([&cfg, &db, &engine, &updater](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");

        auto stats = db.get_dashboard_stats();
        auto ver = updater.get_status(false);
        auto s = db.get_settings();

        crow::json::wvalue w;
        w["total_keys"] = stats.total_keys;
        w["active_keys"] = stats.active_keys;
        w["online_keys"] = stats.online_keys;
        w["suspended_keys"] = stats.suspended_keys;
        w["expired_keys"] = stats.expired_keys;
        w["total_rx_bytes"] = stats.total_rx_bytes;
        w["total_tx_bytes"] = stats.total_tx_bytes;
        w["interface_up"] = engine.is_interface_up();
        w["interface_name"] = s.interface_name;
        w["endpoint"] = s.endpoint + ":" + std::to_string(s.listen_port);
        w["mock_mode"] = cfg.mock_mode;
        w["amneziawg"] = updater_to_json(ver);
        return crow::response(200, w);
    });

    // ---- Plans (Paginated) ----
    CROW_ROUTE(app, "/api/v1/plans")([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.authenticated) return json_error(401, "Unauthorized");
        int page = parse_int_param(req, "page", 1, 1, 10000000);
        int page_size = parse_int_param(req, "page_size", 25, 1, 200);
        auto paged = db.list_plans_paged(page, page_size);
        std::vector<crow::json::wvalue> arr;
        arr.reserve(paged.items.size());
        for (const auto& p : paged.items) arr.push_back(plan_to_json(p));
        crow::json::wvalue w;
        w["plans"] = std::move(arr);
        w["pagination"] = pagination_to_json(paged);
        return crow::response(200, w);
    });

    CROW_ROUTE(app, "/api/v1/plans").methods(crow::HTTPMethod::POST)([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        auto body = crow::json::load(req.body);
        if (!body || !body.has("name")) return json_error(400, "name is required");

        Plan p;
        p.name = std::string(body["name"].s());
        p.description = body.has("description") ? std::string(body["description"].s()) : "";
        p.duration_days = body.has("duration_days") ? static_cast<int>(body["duration_days"].i()) : 30;
        double gb = body.has("data_limit_gb") ? body["data_limit_gb"].d() : 0.0;
        p.data_limit_bytes = gb > 0 ? static_cast<int64_t>(gb * 1024.0 * 1024.0 * 1024.0) : 0;
        if (body.has("download_limit_kbps")) {
            p.download_limit_kbps = std::max(0, static_cast<int>(body["download_limit_kbps"].i()));
        } else if (body.has("download_limit_mbps")) {
            double mbps = body["download_limit_mbps"].d();
            p.download_limit_kbps = mbps > 0 ? static_cast<int>(mbps * 1000.0 + 0.5) : 0;
        }
        if (body.has("upload_limit_kbps")) {
            p.upload_limit_kbps = std::max(0, static_cast<int>(body["upload_limit_kbps"].i()));
        } else if (body.has("upload_limit_mbps")) {
            double mbps = body["upload_limit_mbps"].d();
            p.upload_limit_kbps = mbps > 0 ? static_cast<int>(mbps * 1000.0 + 0.5) : 0;
        }
        if (body.has("price")) {
            p.price_usd = body["price"].d();
        } else {
            p.price_usd = body.has("price_usd") ? body["price_usd"].d() : 0.0;
        }
        p.currency = body.has("currency") ? std::string(body["currency"].s()) : "USD";
        if (p.currency != "USD" && p.currency != "MMK" && p.currency != "THB") {
            return json_error(400, "currency must be USD, MMK, or THB");
        }
        p.active = !body.has("active") || body["active"].b();

        auto created = db.create_plan(p);
        db.add_audit_log(auth.actor, "plan_created", created.name);
        return crow::response(201, plan_to_json(created));
    });

    CROW_ROUTE(app, "/api/v1/plans/<int>").methods(crow::HTTPMethod::Delete)([&cfg, &db](const crow::request& req, int id) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        if (!db.delete_plan(id)) return json_error(404, "Plan not found");
        db.add_audit_log(auth.actor, "plan_deleted", "Plan #" + std::to_string(id));
        crow::json::wvalue w;
        w["ok"] = true;
        return crow::response(200, w);
    });

    // ---- VPN Keys (Admin + Storefront API, Paginated for Millions of Rows) ----
    CROW_ROUTE(app, "/api/v1/keys")([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.authenticated) return json_error(401, "Unauthorized");

        std::string status = req.url_params.get("status") ? req.url_params.get("status") : "";
        std::string search = req.url_params.get("search") ? req.url_params.get("search") : "";
        int page = parse_int_param(req, "page", 1, 1, 100000000);
        int page_size = parse_int_param(req, "page_size", 25, 1, 200);
        int64_t after_id = parse_i64_param(req, "after_id", 0);

        auto paged = db.list_keys_paged(status, search, page, page_size, after_id);
        std::vector<crow::json::wvalue> arr;
        arr.reserve(paged.items.size());
        for (const auto& k : paged.items) arr.push_back(key_to_json(k));
        crow::json::wvalue w;
        w["keys"] = std::move(arr);
        w["pagination"] = pagination_to_json(paged);
        if (!paged.items.empty()) {
            w["next_after_id"] = paged.items.back().id;
        }
        return crow::response(200, w);
    });

    CROW_ROUTE(app, "/api/v1/keys").methods(crow::HTTPMethod::POST)([&cfg, &db, &engine](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.authenticated) return json_error(401, "Unauthorized");

        auto body = crow::json::load(req.body);
        if (!body) return json_error(400, "Invalid JSON body");

        std::string base_name = body.has("name") ? std::string(body["name"].s()) : "Customer";
        std::string order_id = body.has("order_id") ? std::string(body["order_id"].s()) : "";
        int64_t plan_id = body.has("plan_id") ? body["plan_id"].i() : 0;
        int duration_days = body.has("duration_days") ? static_cast<int>(body["duration_days"].i()) : 30;
        double data_limit_gb = body.has("data_limit_gb") ? body["data_limit_gb"].d() : 0.0;
        int download_limit_kbps = 0;
        int upload_limit_kbps = 0;
        bool has_dl = body.has("download_limit_kbps") || body.has("download_limit_mbps");
        bool has_ul = body.has("upload_limit_kbps") || body.has("upload_limit_mbps");
        if (body.has("download_limit_kbps")) {
            download_limit_kbps = std::max(0, static_cast<int>(body["download_limit_kbps"].i()));
        } else if (body.has("download_limit_mbps")) {
            double mbps = body["download_limit_mbps"].d();
            download_limit_kbps = mbps > 0 ? static_cast<int>(mbps * 1000.0 + 0.5) : 0;
        }
        if (body.has("upload_limit_kbps")) {
            upload_limit_kbps = std::max(0, static_cast<int>(body["upload_limit_kbps"].i()));
        } else if (body.has("upload_limit_mbps")) {
            double mbps = body["upload_limit_mbps"].d();
            upload_limit_kbps = mbps > 0 ? static_cast<int>(mbps * 1000.0 + 0.5) : 0;
        }
        int count = body.has("count") ? static_cast<int>(body["count"].i()) : 1;
        if (count < 1) count = 1;
        if (count > 100) return json_error(400, "Maximum bulk count is 100 per request");

        int64_t data_limit_bytes = data_limit_gb > 0 ? static_cast<int64_t>(data_limit_gb * 1024.0 * 1024.0 * 1024.0) : 0;
        if (plan_id > 0) {
            auto plan = db.get_plan(plan_id);
            if (!plan.has_value()) return json_error(404, "Plan not found");
            if (!body.has("duration_days")) duration_days = plan->duration_days;
            if (!body.has("data_limit_gb")) data_limit_bytes = plan->data_limit_bytes;
            if (!has_dl) download_limit_kbps = plan->download_limit_kbps;
            if (!has_ul) upload_limit_kbps = plan->upload_limit_kbps;
        }

        auto settings = db.get_settings();
        int64_t now = crypto::now_unix();
        int64_t expires_at = (duration_days > 0) ? (now + static_cast<int64_t>(duration_days) * 86400LL) : 0;

        try {
            std::vector<crow::json::wvalue> created_list;
            for (int i = 0; i < count; ++i) {
                auto kp = crypto::generate_wg_keypair();
                VpnKey k;
                k.license_code = crypto::generate_license_code();
                k.name = (count == 1) ? base_name : (base_name + " #" + std::to_string(i + 1));
                k.order_id = order_id;
                k.plan_id = plan_id;
                k.public_key = kp.public_key;
                k.private_key = kp.private_key;
                k.preshared_key = crypto::generate_preshared_key();
                k.allocated_ip = db.allocate_next_ip(settings.subnet, settings.server_ip);
                k.status = "active";
                k.created_at = now;
                k.expires_at = expires_at;
                k.data_limit_bytes = data_limit_bytes;
                k.download_limit_kbps = download_limit_kbps;
                k.upload_limit_kbps = upload_limit_kbps;

                VpnKey saved = db.create_key(k);
                engine.add_peer_live(saved);
                std::string conf = engine.generate_client_config(settings, saved);
                created_list.push_back(key_to_json(saved, true, conf));
            }

            db.add_audit_log(auth.actor, "key_created",
                             "Created " + std::to_string(count) + " key(s) for " + base_name);

            if (count == 1) {
                return crow::response(201, std::move(created_list[0]));
            }
            crow::json::wvalue w;
            w["count"] = count;
            w["keys"] = std::move(created_list);
            return crow::response(201, w);
        } catch (const std::exception& ex) {
            return json_error(500, ex.what());
        }
    });

    CROW_ROUTE(app, "/api/v1/keys/<int>")([&cfg, &db, &engine](const crow::request& req, int id) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.authenticated) return json_error(401, "Unauthorized");
        auto key = db.get_key(id);
        if (!key.has_value()) return json_error(404, "Key not found");
        auto s = db.get_settings();
        std::string conf = engine.generate_client_config(s, *key);
        return crow::response(200, key_to_json(*key, true, conf));
    });

    CROW_ROUTE(app, "/api/v1/keys/<int>/config")([&cfg, &db, &engine](const crow::request& req, int id) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.authenticated) return json_error(401, "Unauthorized");
        auto key = db.get_key(id);
        if (!key.has_value()) return json_error(404, "Key not found");
        auto s = db.get_settings();
        std::string conf = engine.generate_client_config(s, *key);
        crow::response r(200, conf);
        r.set_header("Content-Type", "text/plain; charset=utf-8");
        r.set_header("Content-Disposition", "attachment; filename=\"amneziawg-" + key->license_code + ".conf\"");
        return r;
    });

    CROW_ROUTE(app, "/api/v1/keys/<int>/suspend").methods(crow::HTTPMethod::POST)([&cfg, &db, &engine](const crow::request& req, int id) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.authenticated) return json_error(401, "Unauthorized");
        auto key = db.get_key(id);
        if (!key.has_value()) return json_error(404, "Key not found");
        db.update_key_status(id, "suspended");
        engine.remove_peer_live(key->public_key);
        db.add_audit_log(auth.actor, "key_suspended", key->license_code);
        crow::json::wvalue w;
        w["ok"] = true;
        w["status"] = "suspended";
        return crow::response(200, w);
    });

    CROW_ROUTE(app, "/api/v1/keys/<int>/resume").methods(crow::HTTPMethod::POST)([&cfg, &db, &engine](const crow::request& req, int id) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.authenticated) return json_error(401, "Unauthorized");
        auto key = db.get_key(id);
        if (!key.has_value()) return json_error(404, "Key not found");
        db.update_key_status(id, "active");
        key->status = "active";
        engine.add_peer_live(*key);
        db.add_audit_log(auth.actor, "key_resumed", key->license_code);
        crow::json::wvalue w;
        w["ok"] = true;
        w["status"] = "active";
        return crow::response(200, w);
    });

    CROW_ROUTE(app, "/api/v1/keys/<int>/renew").methods(crow::HTTPMethod::POST)([&cfg, &db, &engine](const crow::request& req, int id) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.authenticated) return json_error(401, "Unauthorized");
        auto key = db.get_key(id);
        if (!key.has_value()) return json_error(404, "Key not found");

        auto body = crow::json::load(req.body);
        int add_days = (body && body.has("add_days")) ? static_cast<int>(body["add_days"].i()) : 30;
        bool reset_traffic = (body && body.has("reset_traffic")) ? body["reset_traffic"].b() : false;
        std::optional<int64_t> new_limit;
        if (body && body.has("data_limit_gb")) {
            double gb = body["data_limit_gb"].d();
            new_limit = gb > 0 ? static_cast<int64_t>(gb * 1024.0 * 1024.0 * 1024.0) : 0;
        }

        db.renew_key(id, add_days, reset_traffic, new_limit);
        auto updated = db.get_key(id);
        if (updated.has_value()) engine.add_peer_live(*updated);
        db.add_audit_log(auth.actor, "key_renewed", key->license_code + " +" + std::to_string(add_days) + "d");
        return crow::response(200, key_to_json(*updated));
    });

    CROW_ROUTE(app, "/api/v1/keys/<int>/bandwidth").methods(crow::HTTPMethod::PUT)([&cfg, &db, &engine](const crow::request& req, int id) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.authenticated) return json_error(401, "Unauthorized");
        auto key = db.get_key(id);
        if (!key.has_value()) return json_error(404, "Key not found");

        auto body = crow::json::load(req.body);
        if (!body) return json_error(400, "Invalid JSON body");

        int dl_kbps = key->download_limit_kbps;
        int ul_kbps = key->upload_limit_kbps;

        if (body.has("download_limit_kbps")) {
            dl_kbps = std::max(0, static_cast<int>(body["download_limit_kbps"].i()));
        } else if (body.has("download_limit_mbps")) {
            double mbps = body["download_limit_mbps"].d();
            dl_kbps = mbps > 0 ? static_cast<int>(mbps * 1000.0 + 0.5) : 0;
        }
        if (body.has("upload_limit_kbps")) {
            ul_kbps = std::max(0, static_cast<int>(body["upload_limit_kbps"].i()));
        } else if (body.has("upload_limit_mbps")) {
            double mbps = body["upload_limit_mbps"].d();
            ul_kbps = mbps > 0 ? static_cast<int>(mbps * 1000.0 + 0.5) : 0;
        }

        if (dl_kbps > 10000000 || ul_kbps > 10000000) {
            return json_error(400, "Bandwidth limit exceeds 10,000 Mbps maximum");
        }

        db.update_key_bandwidth(id, dl_kbps, ul_kbps);
        engine.sync_bandwidth_limits();
        auto updated = db.get_key(id);

        auto fmt_rate = [](int kbps) -> std::string {
            if (kbps <= 0) return "unlimited";
            std::ostringstream os;
            os << (static_cast<double>(kbps) / 1000.0) << " Mbps";
            return os.str();
        };
        db.add_audit_log(
            auth.actor,
            "key_bandwidth_updated",
            key->license_code + " down=" + fmt_rate(dl_kbps) + " up=" + fmt_rate(ul_kbps));
        return crow::response(200, key_to_json(*updated));
    });

    CROW_ROUTE(app, "/api/v1/keys/<int>").methods(crow::HTTPMethod::Delete)([&cfg, &db, &engine](const crow::request& req, int id) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.authenticated) return json_error(401, "Unauthorized");
        auto key = db.get_key(id);
        if (!key.has_value()) return json_error(404, "Key not found");
        db.delete_key(id);
        engine.remove_peer_live(key->public_key);
        db.add_audit_log(auth.actor, "key_deleted", key->license_code + " (" + key->name + ")");
        crow::json::wvalue w;
        w["ok"] = true;
        return crow::response(200, w);
    });

    // ---- AmneziaWG 2.0 Settings (Admin) ----
    CROW_ROUTE(app, "/api/v1/settings")([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        return crow::response(200, settings_to_json(db.get_settings()));
    });

    CROW_ROUTE(app, "/api/v1/settings").methods(crow::HTTPMethod::PUT)([&cfg, &db, &engine](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        auto body = crow::json::load(req.body);
        if (!body) return json_error(400, "Invalid JSON");

        auto s = db.get_settings();
        if (body.has("endpoint")) s.endpoint = std::string(body["endpoint"].s());
        if (body.has("listen_port")) s.listen_port = static_cast<int>(body["listen_port"].i());
        if (body.has("dns")) s.dns = std::string(body["dns"].s());
        if (body.has("mtu")) s.mtu = static_cast<int>(body["mtu"].i());
        if (body.has("jc")) s.jc = static_cast<int>(body["jc"].i());
        if (body.has("jmin")) s.jmin = static_cast<int>(body["jmin"].i());
        if (body.has("jmax")) s.jmax = static_cast<int>(body["jmax"].i());
        if (body.has("s1")) s.s1 = static_cast<int>(body["s1"].i());
        if (body.has("s2")) s.s2 = static_cast<int>(body["s2"].i());
        if (body.has("s3")) s.s3 = static_cast<int>(body["s3"].i());
        if (body.has("s4")) s.s4 = static_cast<int>(body["s4"].i());
        if (body.has("h1")) s.h1 = std::string(body["h1"].s());
        if (body.has("h2")) s.h2 = std::string(body["h2"].s());
        if (body.has("h3")) s.h3 = std::string(body["h3"].s());
        if (body.has("h4")) s.h4 = std::string(body["h4"].s());
        if (body.has("i1")) s.i1 = std::string(body["i1"].s());
        if (body.has("i2")) s.i2 = std::string(body["i2"].s());
        if (body.has("i3")) s.i3 = std::string(body["i3"].s());
        if (body.has("i4")) s.i4 = std::string(body["i4"].s());
        if (body.has("i5")) s.i5 = std::string(body["i5"].s());

        db.save_settings(s);
        bool apply_now = !body.has("apply_now") || body["apply_now"].b();
        if (apply_now) engine.restart_interface();
        db.add_audit_log(auth.actor, "settings_updated", "Updated AmneziaWG 2.0 server settings");
        return crow::response(200, settings_to_json(s));
    });

    CROW_ROUTE(app, "/api/v1/settings/randomize").methods(crow::HTTPMethod::POST)([&cfg, &db, &engine](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        auto s = db.get_settings();
        AmneziaWgEngine::randomize_obfuscation(s);
        db.save_settings(s);
        engine.restart_interface();
        db.add_audit_log(auth.actor, "obfuscation_randomized", "Randomized AmneziaWG 2.0 parameters & restarted tunnel");
        return crow::response(200, settings_to_json(s));
    });

    // ---- SMTP & 2FA Settings (Admin) ----
    CROW_ROUTE(app, "/api/v1/settings/smtp")([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        return crow::response(200, smtp_to_json(db.get_smtp_settings()));
    });

    CROW_ROUTE(app, "/api/v1/settings/smtp").methods(crow::HTTPMethod::PUT)([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        auto body = crow::json::load(req.body);
        if (!body) return json_error(400, "Invalid JSON");

        auto s = db.get_smtp_settings();
        if (body.has("host")) s.host = std::string(body["host"].s());
        if (body.has("port")) s.port = std::clamp(static_cast<int>(body["port"].i()), 1, 65535);
        if (body.has("username")) s.username = std::string(body["username"].s());
        if (body.has("password")) {
            std::string pw = std::string(body["password"].s());
            if (!pw.empty()) s.password = pw;
        }
        if (body.has("clear_password") && body["clear_password"].b()) {
            s.password.clear();
        }
        if (body.has("from_email")) s.from_email = std::string(body["from_email"].s());
        if (body.has("from_name")) s.from_name = std::string(body["from_name"].s());
        if (body.has("security")) {
            std::string sec = std::string(body["security"].s());
            if (sec != "starttls" && sec != "ssl" && sec != "none") {
                return json_error(400, "security must be starttls, ssl, or none");
            }
            s.security = sec;
        }
        if (body.has("admin_email")) s.admin_email = std::string(body["admin_email"].s());
        if (body.has("twofa_enabled")) s.twofa_enabled = body["twofa_enabled"].b();

        if (s.twofa_enabled) {
            if (s.host.empty()) return json_error(400, "Configure SMTP host before enabling Email 2FA");
            if (s.admin_email.empty() || s.admin_email.find('@') == std::string::npos) {
                return json_error(400, "Valid admin 2FA email is required before enabling Email 2FA");
            }
        }

        db.save_smtp_settings(s);
        db.add_audit_log(
            auth.actor,
            "smtp_settings_updated",
            "host=" + s.host + " twofa=" + (s.twofa_enabled ? "enabled" : "disabled"));
        return crow::response(200, smtp_to_json(s));
    });

    CROW_ROUTE(app, "/api/v1/settings/smtp/test").methods(crow::HTTPMethod::POST)([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");

        auto s = db.get_smtp_settings();
        std::string target = s.admin_email;
        auto body = crow::json::load(req.body);
        if (body) {
            if (body.has("host") && !std::string(body["host"].s()).empty()) s.host = std::string(body["host"].s());
            if (body.has("port")) s.port = std::clamp(static_cast<int>(body["port"].i()), 1, 65535);
            if (body.has("username")) s.username = std::string(body["username"].s());
            if (body.has("password") && !std::string(body["password"].s()).empty()) s.password = std::string(body["password"].s());
            if (body.has("from_email")) s.from_email = std::string(body["from_email"].s());
            if (body.has("from_name")) s.from_name = std::string(body["from_name"].s());
            if (body.has("security")) s.security = std::string(body["security"].s());
            if (body.has("test_email") && !std::string(body["test_email"].s()).empty()) {
                target = std::string(body["test_email"].s());
            } else if (body.has("admin_email") && !std::string(body["admin_email"].s()).empty()) {
                target = std::string(body["admin_email"].s());
            }
        }

        auto sent = SmtpClient::send_email(
            s,
            target,
            "Marrow:VPN SMTP Test",
            "Your Marrow:VPN SMTP relay configuration is working for Email 2FA.",
            cfg.mock_mode);
        crow::json::wvalue w;
        w["ok"] = sent.ok;
        w["message"] = sent.message;
        db.add_audit_log(auth.actor, "smtp_test", sent.ok ? ("Success -> " + target) : ("Failed: " + sent.message));
        return crow::response(sent.ok ? 200 : 502, w);
    });

    // ---- One-Click AmneziaWG Updater & Tunnel Control (Admin) ----
    CROW_ROUTE(app, "/api/v1/system/restart-tunnel").methods(crow::HTTPMethod::POST)([&cfg, &db, &engine](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        bool ok = engine.restart_interface();
        db.add_audit_log(auth.actor, "tunnel_restarted", ok ? "Success" : "Failed");
        crow::json::wvalue w;
        w["ok"] = ok;
        return crow::response(ok ? 200 : 500, w);
    });

    CROW_ROUTE(app, "/api/v1/system/amneziawg/status")([&cfg, &db, &updater](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        bool check = req.url_params.get("check") != nullptr && std::string(req.url_params.get("check")) == "1";
        return crow::response(200, updater_to_json(updater.get_status(check)));
    });

    CROW_ROUTE(app, "/api/v1/system/amneziawg/update").methods(crow::HTTPMethod::POST)([&cfg, &db, &engine, &updater](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");

        bool started = updater.trigger_update([&engine, &db, actor = auth.actor](bool ok) {
            if (ok) {
                engine.restart_interface();
                db.add_audit_log(actor, "amneziawg_updated", "One-click AmneziaWG update completed and tunnel reloaded");
            } else {
                db.add_audit_log(actor, "amneziawg_update_failed", "One-click AmneziaWG update failed (rolled back)");
            }
        });

        if (!started) {
            return json_error(409, "An AmneziaWG update is already in progress");
        }
        db.add_audit_log(auth.actor, "amneziawg_update_started", "Triggered one-click AmneziaWG update");
        return crow::response(202, updater_to_json(updater.get_status(false)));
    });

    // ---- Storefront API Keys (Admin, Paginated) ----
    CROW_ROUTE(app, "/api/v1/api-keys")([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        int page = parse_int_param(req, "page", 1, 1, 10000000);
        int page_size = parse_int_param(req, "page_size", 25, 1, 200);
        auto paged = db.list_api_keys_paged(page, page_size);
        std::vector<crow::json::wvalue> arr;
        arr.reserve(paged.items.size());
        for (const auto& k : paged.items) {
            crow::json::wvalue item;
            item["id"] = k.id;
            item["name"] = k.name;
            item["key_prefix"] = k.key_prefix;
            item["scopes"] = k.scopes;
            item["active"] = k.active;
            item["created_at"] = k.created_at;
            item["last_used_at"] = k.last_used_at;
            arr.push_back(std::move(item));
        }
        crow::json::wvalue w;
        w["api_keys"] = std::move(arr);
        w["pagination"] = pagination_to_json(paged);
        return crow::response(200, w);
    });

    CROW_ROUTE(app, "/api/v1/api-keys").methods(crow::HTTPMethod::POST)([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        auto body = crow::json::load(req.body);
        std::string name = (body && body.has("name")) ? std::string(body["name"].s()) : "Storefront Integration";
        std::string scopes = (body && body.has("scopes")) ? std::string(body["scopes"].s()) : "keys:read,keys:write,plans:read";
        auto [meta, raw_key] = db.create_api_key(name, scopes);
        db.add_audit_log(auth.actor, "api_key_created", meta.name + " (" + meta.key_prefix + "...)");
        crow::json::wvalue w;
        w["id"] = meta.id;
        w["name"] = meta.name;
        w["key_prefix"] = meta.key_prefix;
        w["raw_key"] = raw_key; // Shown once!
        w["scopes"] = meta.scopes;
        return crow::response(201, w);
    });

    CROW_ROUTE(app, "/api/v1/api-keys/<int>").methods(crow::HTTPMethod::Delete)([&cfg, &db](const crow::request& req, int id) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        if (!db.revoke_api_key(id)) return json_error(404, "API key not found");
        db.add_audit_log(auth.actor, "api_key_revoked", "API Key #" + std::to_string(id));
        crow::json::wvalue w;
        w["ok"] = true;
        return crow::response(200, w);
    });

    // ---- Audit Logs (Admin, Paginated) ----
    CROW_ROUTE(app, "/api/v1/audit-logs")([&cfg, &db](const crow::request& req) {
        auto auth = authenticate(req, cfg, db);
        if (!auth.is_admin) return json_error(403, "Admin token required");
        std::string search = req.url_params.get("search") ? req.url_params.get("search") : "";
        int page = parse_int_param(req, "page", 1, 1, 100000000);
        int page_size = parse_int_param(req, "page_size", 50, 1, 200);
        auto paged = db.list_audit_logs_paged(search, page, page_size);
        std::vector<crow::json::wvalue> arr;
        arr.reserve(paged.items.size());
        for (const auto& l : paged.items) {
            crow::json::wvalue item;
            item["id"] = l.id;
            item["actor"] = l.actor;
            item["action"] = l.action;
            item["details"] = l.details;
            item["created_at"] = l.created_at;
            arr.push_back(std::move(item));
        }
        crow::json::wvalue w;
        w["logs"] = std::move(arr);
        w["pagination"] = pagination_to_json(paged);
        return crow::response(200, w);
    });
}

} // namespace awg
