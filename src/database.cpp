#include "database.hpp"
#include "crypto.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <algorithm>
#include <cstring>
#include <set>
#include <stdexcept>

namespace awg {

namespace {
std::string col_text(sqlite3_stmt* stmt, int col) {
    const unsigned char* t = sqlite3_column_text(stmt, col);
    return t ? reinterpret_cast<const char*>(t) : "";
}

uint32_t ipv4_to_u32(const std::string& ip) {
    struct in_addr addr{};
    if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) {
        throw std::runtime_error("Invalid IPv4 address: " + ip);
    }
    return ntohl(addr.s_addr);
}

std::string u32_to_ipv4(uint32_t val) {
    struct in_addr addr{};
    addr.s_addr = htonl(val);
    char buf[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &addr, buf, sizeof(buf));
    return std::string(buf);
}
} // namespace

Database::Database(const std::string& path) {
    if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) {
        std::string err = db_ ? sqlite3_errmsg(db_) : "unknown error";
        throw std::runtime_error("Failed to open SQLite database '" + path + "': " + err);
    }
    sqlite3_busy_timeout(db_, 10000);
    exec_unlocked("PRAGMA journal_mode=WAL;");
    exec_unlocked("PRAGMA synchronous=NORMAL;");
    exec_unlocked("PRAGMA foreign_keys=ON;");
    exec_unlocked("PRAGMA temp_store=MEMORY;");
    exec_unlocked("PRAGMA cache_size=-64000;");
    exec_unlocked("PRAGMA mmap_size=268435456;");
}

Database::~Database() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void Database::exec_unlocked(const std::string& sql) {
    char* err = nullptr;
    if (sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "SQLite exec error";
        sqlite3_free(err);
        throw std::runtime_error(msg);
    }
}

void Database::init_schema(const AppConfig& cfg) {
    std::lock_guard<std::mutex> lock(mu_);

    exec_unlocked(R"SQL(
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            interface_name TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            listen_port INTEGER NOT NULL,
            server_ip TEXT NOT NULL,
            subnet TEXT NOT NULL,
            dns TEXT NOT NULL,
            mtu INTEGER NOT NULL DEFAULT 1280,
            server_private_key TEXT NOT NULL,
            server_public_key TEXT NOT NULL,
            jc INTEGER NOT NULL DEFAULT 4,
            jmin INTEGER NOT NULL DEFAULT 40,
            jmax INTEGER NOT NULL DEFAULT 70,
            s1 INTEGER NOT NULL DEFAULT 35,
            s2 INTEGER NOT NULL DEFAULT 55,
            s3 INTEGER NOT NULL DEFAULT 20,
            s4 INTEGER NOT NULL DEFAULT 16,
            h1 TEXT NOT NULL DEFAULT '100000001-199999999',
            h2 TEXT NOT NULL DEFAULT '200000001-299999999',
            h3 TEXT NOT NULL DEFAULT '300000001-399999999',
            h4 TEXT NOT NULL DEFAULT '400000001-499999999',
            i1 TEXT NOT NULL DEFAULT '',
            i2 TEXT NOT NULL DEFAULT '',
            i3 TEXT NOT NULL DEFAULT '',
            i4 TEXT NOT NULL DEFAULT '',
            i5 TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS plans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            duration_days INTEGER NOT NULL DEFAULT 30,
            data_limit_bytes INTEGER NOT NULL DEFAULT 0,
            download_limit_kbps INTEGER NOT NULL DEFAULT 0,
            upload_limit_kbps INTEGER NOT NULL DEFAULT 0,
            price_usd REAL NOT NULL DEFAULT 0.0,
            currency TEXT NOT NULL DEFAULT 'USD',
            active INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vpn_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            license_code TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            order_id TEXT NOT NULL DEFAULT '',
            plan_id INTEGER NOT NULL DEFAULT 0,
            public_key TEXT UNIQUE NOT NULL,
            private_key TEXT NOT NULL,
            preshared_key TEXT NOT NULL,
            allocated_ip TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL DEFAULT 0,
            data_limit_bytes INTEGER NOT NULL DEFAULT 0,
            download_limit_kbps INTEGER NOT NULL DEFAULT 0,
            upload_limit_kbps INTEGER NOT NULL DEFAULT 0,
            rx_bytes INTEGER NOT NULL DEFAULT 0,
            tx_bytes INTEGER NOT NULL DEFAULT 0,
            last_raw_rx INTEGER NOT NULL DEFAULT 0,
            last_raw_tx INTEGER NOT NULL DEFAULT 0,
            last_handshake INTEGER NOT NULL DEFAULT 0,
            last_endpoint TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            key_prefix TEXT NOT NULL,
            key_hash TEXT UNIQUE NOT NULL,
            scopes TEXT NOT NULL DEFAULT 'keys:read,keys:write,plans:read',
            active INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL,
            last_used_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS smtp_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            host TEXT NOT NULL DEFAULT '',
            port INTEGER NOT NULL DEFAULT 587,
            username TEXT NOT NULL DEFAULT '',
            password TEXT NOT NULL DEFAULT '',
            from_email TEXT NOT NULL DEFAULT '',
            from_name TEXT NOT NULL DEFAULT 'Marrow:VPN',
            security TEXT NOT NULL DEFAULT 'starttls',
            twofa_enabled INTEGER NOT NULL DEFAULT 0,
            admin_email TEXT NOT NULL DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_vpn_keys_status ON vpn_keys(status);
        CREATE INDEX IF NOT EXISTS idx_vpn_keys_status_id ON vpn_keys(status, id DESC);
        CREATE INDEX IF NOT EXISTS idx_vpn_keys_license ON vpn_keys(license_code);
        CREATE INDEX IF NOT EXISTS idx_vpn_keys_name ON vpn_keys(name COLLATE NOCASE);
        CREATE INDEX IF NOT EXISTS idx_vpn_keys_order ON vpn_keys(order_id COLLATE NOCASE);
        CREATE INDEX IF NOT EXISTS idx_vpn_keys_ip ON vpn_keys(allocated_ip);
        CREATE INDEX IF NOT EXISTS idx_vpn_keys_pubkey ON vpn_keys(public_key);
        CREATE INDEX IF NOT EXISTS idx_vpn_keys_enforcer ON vpn_keys(status, expires_at, data_limit_bytes);
        CREATE INDEX IF NOT EXISTS idx_vpn_keys_handshake ON vpn_keys(status, last_handshake);
        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor COLLATE NOCASE);
        CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action COLLATE NOCASE);
    )SQL");

    exec_unlocked("INSERT OR IGNORE INTO smtp_settings (id) VALUES (1);");

    // Safe schema migrations for existing databases
    const char* migrations[] = {
        "ALTER TABLE plans ADD COLUMN download_limit_kbps INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE plans ADD COLUMN upload_limit_kbps INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE plans ADD COLUMN currency TEXT NOT NULL DEFAULT 'USD';",
        "ALTER TABLE vpn_keys ADD COLUMN download_limit_kbps INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE vpn_keys ADD COLUMN upload_limit_kbps INTEGER NOT NULL DEFAULT 0;",
    };
    for (const char* sql : migrations) {
        char* err = nullptr;
        if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK) {
            sqlite3_free(err);
        }
    }

    // Seed default admin if none exists
    {
        sqlite3_stmt* stmt = nullptr;
        sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM admins;", -1, &stmt, nullptr);
        int count = 0;
        if (sqlite3_step(stmt) == SQLITE_ROW) count = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);

        if (count == 0) {
            std::string hash = crypto::hash_password(cfg.admin_password);
            sqlite3_prepare_v2(
                db_, "INSERT INTO admins (username, password_hash, created_at) VALUES (?, ?, ?);",
                -1, &stmt, nullptr);
            sqlite3_bind_text(stmt, 1, cfg.admin_username.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, hash.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 3, crypto::now_unix());
            sqlite3_step(stmt);
            sqlite3_finalize(stmt);
        }
    }

    // Seed default ServerSettings if none exists
    {
        sqlite3_stmt* stmt = nullptr;
        sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM settings WHERE id = 1;", -1, &stmt, nullptr);
        int count = 0;
        if (sqlite3_step(stmt) == SQLITE_ROW) count = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);

        if (count == 0) {
            auto kp = crypto::generate_wg_keypair();
            sqlite3_prepare_v2(
                db_,
                "INSERT INTO settings (id, interface_name, endpoint, listen_port, server_ip, subnet, dns, mtu, "
                "server_private_key, server_public_key) VALUES (1, ?, ?, ?, ?, ?, ?, 1280, ?, ?);",
                -1, &stmt, nullptr);
            sqlite3_bind_text(stmt, 1, cfg.default_interface.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, cfg.default_endpoint.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(stmt, 3, cfg.default_port);
            sqlite3_bind_text(stmt, 4, cfg.default_server_ip.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 5, cfg.default_subnet.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 6, cfg.default_dns.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 7, kp.private_key.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 8, kp.public_key.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(stmt);
            sqlite3_finalize(stmt);
        }
    }

    // Seed starter commercial plans if none exists
    {
        sqlite3_stmt* stmt = nullptr;
        sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM plans;", -1, &stmt, nullptr);
        int count = 0;
        if (sqlite3_step(stmt) == SQLITE_ROW) count = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);

        if (count == 0) {
            const int64_t now = crypto::now_unix();
            const int64_t gb = 1024LL * 1024LL * 1024LL;
            struct SeedPlan { const char* name; const char* desc; int days; int64_t bytes; double price; };
            SeedPlan seeds[] = {
                {"Monthly 100GB", "30 days access with 100 GB high-speed AmneziaWG 2.0 traffic", 30, 100 * gb, 4.99},
                {"Monthly Unlimited", "30 days unlimited AmneziaWG 2.0 traffic", 30, 0, 7.99},
                {"Quarterly Pro", "90 days unlimited AmneziaWG 2.0 traffic", 90, 0, 19.99},
                {"Annual VIP", "365 days unlimited AmneziaWG 2.0 traffic", 365, 0, 59.99},
            };
            for (const auto& sp : seeds) {
                sqlite3_prepare_v2(
                    db_,
                    "INSERT INTO plans (name, description, duration_days, data_limit_bytes, price_usd, active, created_at) "
                    "VALUES (?, ?, ?, ?, ?, 1, ?);",
                    -1, &stmt, nullptr);
                sqlite3_bind_text(stmt, 1, sp.name, -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(stmt, 2, sp.desc, -1, SQLITE_TRANSIENT);
                sqlite3_bind_int(stmt, 3, sp.days);
                sqlite3_bind_int64(stmt, 4, sp.bytes);
                sqlite3_bind_double(stmt, 5, sp.price);
                sqlite3_bind_int64(stmt, 6, now);
                sqlite3_step(stmt);
                sqlite3_finalize(stmt);
            }
        }
    }
}

bool Database::verify_admin(const std::string& username, const std::string& password) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, "SELECT password_hash FROM admins WHERE username = ?;", -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = false;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        std::string hash = col_text(stmt, 0);
        ok = crypto::verify_password(password, hash);
    }
    sqlite3_finalize(stmt);
    return ok;
}

bool Database::update_admin_password(const std::string& username, const std::string& new_password) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string hash = crypto::hash_password(new_password);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, "UPDATE admins SET password_hash = ? WHERE username = ?;", -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, username.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE) && (sqlite3_changes(db_) > 0);
    sqlite3_finalize(stmt);
    return ok;
}

ServerSettings Database::get_settings() {
    std::lock_guard<std::mutex> lock(mu_);
    ServerSettings s;
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_,
        "SELECT interface_name, endpoint, listen_port, server_ip, subnet, dns, mtu, "
        "server_private_key, server_public_key, jc, jmin, jmax, s1, s2, s3, s4, "
        "h1, h2, h3, h4, i1, i2, i3, i4, i5 FROM settings WHERE id = 1;",
        -1, &stmt, nullptr);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        s.interface_name = col_text(stmt, 0);
        s.endpoint = col_text(stmt, 1);
        s.listen_port = sqlite3_column_int(stmt, 2);
        s.server_ip = col_text(stmt, 3);
        s.subnet = col_text(stmt, 4);
        s.dns = col_text(stmt, 5);
        s.mtu = sqlite3_column_int(stmt, 6);
        s.server_private_key = col_text(stmt, 7);
        s.server_public_key = col_text(stmt, 8);
        s.jc = sqlite3_column_int(stmt, 9);
        s.jmin = sqlite3_column_int(stmt, 10);
        s.jmax = sqlite3_column_int(stmt, 11);
        s.s1 = sqlite3_column_int(stmt, 12);
        s.s2 = sqlite3_column_int(stmt, 13);
        s.s3 = sqlite3_column_int(stmt, 14);
        s.s4 = sqlite3_column_int(stmt, 15);
        s.h1 = col_text(stmt, 16);
        s.h2 = col_text(stmt, 17);
        s.h3 = col_text(stmt, 18);
        s.h4 = col_text(stmt, 19);
        s.i1 = col_text(stmt, 20);
        s.i2 = col_text(stmt, 21);
        s.i3 = col_text(stmt, 22);
        s.i4 = col_text(stmt, 23);
        s.i5 = col_text(stmt, 24);
    }
    sqlite3_finalize(stmt);
    return s;
}

void Database::save_settings(const ServerSettings& s) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_,
        "UPDATE settings SET interface_name=?, endpoint=?, listen_port=?, server_ip=?, subnet=?, dns=?, mtu=?, "
        "jc=?, jmin=?, jmax=?, s1=?, s2=?, s3=?, s4=?, h1=?, h2=?, h3=?, h4=?, i1=?, i2=?, i3=?, i4=?, i5=? "
        "WHERE id = 1;",
        -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, s.interface_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, s.endpoint.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, s.listen_port);
    sqlite3_bind_text(stmt, 4, s.server_ip.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, s.subnet.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, s.dns.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 7, s.mtu);
    sqlite3_bind_int(stmt, 8, s.jc);
    sqlite3_bind_int(stmt, 9, s.jmin);
    sqlite3_bind_int(stmt, 10, s.jmax);
    sqlite3_bind_int(stmt, 11, s.s1);
    sqlite3_bind_int(stmt, 12, s.s2);
    sqlite3_bind_int(stmt, 13, s.s3);
    sqlite3_bind_int(stmt, 14, s.s4);
    sqlite3_bind_text(stmt, 15, s.h1.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 16, s.h2.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 17, s.h3.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 18, s.h4.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 19, s.i1.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 20, s.i2.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 21, s.i3.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 22, s.i4.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 23, s.i5.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        std::string err = sqlite3_errmsg(db_);
        sqlite3_finalize(stmt);
        throw std::runtime_error("Failed to save settings: " + err);
    }
    sqlite3_finalize(stmt);
}

SmtpSettings Database::get_smtp_settings() {
    std::lock_guard<std::mutex> lock(mu_);
    SmtpSettings s;
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_,
        "SELECT host, port, username, password, from_email, from_name, security, twofa_enabled, admin_email "
        "FROM smtp_settings WHERE id = 1;",
        -1, &stmt, nullptr);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        s.host = col_text(stmt, 0);
        s.port = sqlite3_column_int(stmt, 1);
        s.username = col_text(stmt, 2);
        s.password = col_text(stmt, 3);
        s.from_email = col_text(stmt, 4);
        s.from_name = col_text(stmt, 5);
        s.security = col_text(stmt, 6);
        s.twofa_enabled = sqlite3_column_int(stmt, 7) != 0;
        s.admin_email = col_text(stmt, 8);
    }
    sqlite3_finalize(stmt);
    return s;
}

void Database::save_smtp_settings(const SmtpSettings& s) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_,
        "UPDATE smtp_settings SET host=?, port=?, username=?, password=?, from_email=?, from_name=?, "
        "security=?, twofa_enabled=?, admin_email=? WHERE id = 1;",
        -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, s.host.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, s.port);
    sqlite3_bind_text(stmt, 3, s.username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, s.password.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, s.from_email.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, s.from_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, s.security.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 8, s.twofa_enabled ? 1 : 0);
    sqlite3_bind_text(stmt, 9, s.admin_email.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        std::string err = sqlite3_errmsg(db_);
        sqlite3_finalize(stmt);
        throw std::runtime_error("Failed to save SMTP settings: " + err);
    }
    sqlite3_finalize(stmt);
}

std::vector<Plan> Database::list_plans() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<Plan> out;
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_, "SELECT id, name, description, duration_days, data_limit_bytes, download_limit_kbps, upload_limit_kbps, price_usd, currency, active, created_at FROM plans ORDER BY id ASC;",
        -1, &stmt, nullptr);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        Plan p;
        p.id = sqlite3_column_int64(stmt, 0);
        p.name = col_text(stmt, 1);
        p.description = col_text(stmt, 2);
        p.duration_days = sqlite3_column_int(stmt, 3);
        p.data_limit_bytes = sqlite3_column_int64(stmt, 4);
        p.download_limit_kbps = sqlite3_column_int(stmt, 5);
        p.upload_limit_kbps = sqlite3_column_int(stmt, 6);
        p.price_usd = sqlite3_column_double(stmt, 7);
        p.currency = col_text(stmt, 8);
        if (p.currency.empty()) p.currency = "USD";
        p.active = sqlite3_column_int(stmt, 9) != 0;
        p.created_at = sqlite3_column_int64(stmt, 10);
        out.push_back(std::move(p));
    }
    sqlite3_finalize(stmt);
    return out;
}

PagedResult<Plan> Database::list_plans_paged(int page, int page_size) {
    std::lock_guard<std::mutex> lock(mu_);
    page_size = std::clamp(page_size, 1, 200);
    page = std::max(1, page);

    PagedResult<Plan> res;
    res.page_size = page_size;

    sqlite3_stmt* cnt = nullptr;
    sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM plans;", -1, &cnt, nullptr);
    if (sqlite3_step(cnt) == SQLITE_ROW) res.total = sqlite3_column_int64(cnt, 0);
    sqlite3_finalize(cnt);

    res.total_pages = std::max(1, static_cast<int>((res.total + page_size - 1) / page_size));
    res.page = std::min(page, res.total_pages);
    int64_t offset = static_cast<int64_t>(res.page - 1) * page_size;

    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_,
        "SELECT id, name, description, duration_days, data_limit_bytes, download_limit_kbps, upload_limit_kbps, "
        "price_usd, currency, active, created_at FROM plans ORDER BY id ASC LIMIT ? OFFSET ?;",
        -1, &stmt, nullptr);
    sqlite3_bind_int(stmt, 1, page_size);
    sqlite3_bind_int64(stmt, 2, offset);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        Plan p;
        p.id = sqlite3_column_int64(stmt, 0);
        p.name = col_text(stmt, 1);
        p.description = col_text(stmt, 2);
        p.duration_days = sqlite3_column_int(stmt, 3);
        p.data_limit_bytes = sqlite3_column_int64(stmt, 4);
        p.download_limit_kbps = sqlite3_column_int(stmt, 5);
        p.upload_limit_kbps = sqlite3_column_int(stmt, 6);
        p.price_usd = sqlite3_column_double(stmt, 7);
        p.currency = col_text(stmt, 8);
        if (p.currency.empty()) p.currency = "USD";
        p.active = sqlite3_column_int(stmt, 9) != 0;
        p.created_at = sqlite3_column_int64(stmt, 10);
        res.items.push_back(std::move(p));
    }
    sqlite3_finalize(stmt);
    return res;
}

std::optional<Plan> Database::get_plan(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_, "SELECT id, name, description, duration_days, data_limit_bytes, download_limit_kbps, upload_limit_kbps, price_usd, currency, active, created_at FROM plans WHERE id = ?;",
        -1, &stmt, nullptr);
    sqlite3_bind_int64(stmt, 1, id);
    std::optional<Plan> res;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        Plan p;
        p.id = sqlite3_column_int64(stmt, 0);
        p.name = col_text(stmt, 1);
        p.description = col_text(stmt, 2);
        p.duration_days = sqlite3_column_int(stmt, 3);
        p.data_limit_bytes = sqlite3_column_int64(stmt, 4);
        p.download_limit_kbps = sqlite3_column_int(stmt, 5);
        p.upload_limit_kbps = sqlite3_column_int(stmt, 6);
        p.price_usd = sqlite3_column_double(stmt, 7);
        p.currency = col_text(stmt, 8);
        if (p.currency.empty()) p.currency = "USD";
        p.active = sqlite3_column_int(stmt, 9) != 0;
        p.created_at = sqlite3_column_int64(stmt, 10);
        res = std::move(p);
    }
    sqlite3_finalize(stmt);
    return res;
}

Plan Database::create_plan(const Plan& plan) {
    std::lock_guard<std::mutex> lock(mu_);
    Plan created = plan;
    if (created.currency.empty()) created.currency = "USD";
    created.created_at = crypto::now_unix();
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_,
        "INSERT INTO plans (name, description, duration_days, data_limit_bytes, download_limit_kbps, upload_limit_kbps, price_usd, currency, active, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
        -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, created.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, created.description.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, created.duration_days);
    sqlite3_bind_int64(stmt, 4, created.data_limit_bytes);
    sqlite3_bind_int(stmt, 5, created.download_limit_kbps);
    sqlite3_bind_int(stmt, 6, created.upload_limit_kbps);
    sqlite3_bind_double(stmt, 7, created.price_usd);
    sqlite3_bind_text(stmt, 8, created.currency.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 9, created.active ? 1 : 0);
    sqlite3_bind_int64(stmt, 10, created.created_at);
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        std::string err = sqlite3_errmsg(db_);
        sqlite3_finalize(stmt);
        throw std::runtime_error("Failed to create plan: " + err);
    }
    created.id = sqlite3_last_insert_rowid(db_);
    sqlite3_finalize(stmt);
    return created;
}

bool Database::update_plan(const Plan& plan) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string cur = plan.currency.empty() ? "USD" : plan.currency;
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_,
        "UPDATE plans SET name=?, description=?, duration_days=?, data_limit_bytes=?, download_limit_kbps=?, upload_limit_kbps=?, price_usd=?, currency=?, active=? WHERE id=?;",
        -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, plan.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, plan.description.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, plan.duration_days);
    sqlite3_bind_int64(stmt, 4, plan.data_limit_bytes);
    sqlite3_bind_int(stmt, 5, plan.download_limit_kbps);
    sqlite3_bind_int(stmt, 6, plan.upload_limit_kbps);
    sqlite3_bind_double(stmt, 7, plan.price_usd);
    sqlite3_bind_text(stmt, 8, cur.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 9, plan.active ? 1 : 0);
    sqlite3_bind_int64(stmt, 10, plan.id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE) && (sqlite3_changes(db_) > 0);
    sqlite3_finalize(stmt);
    return ok;
}

bool Database::delete_plan(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, "DELETE FROM plans WHERE id = ?;", -1, &stmt, nullptr);
    sqlite3_bind_int64(stmt, 1, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE) && (sqlite3_changes(db_) > 0);
    sqlite3_finalize(stmt);
    return ok;
}

VpnKey Database::row_to_vpn_key(sqlite3_stmt* stmt) {
    VpnKey k;
    k.id = sqlite3_column_int64(stmt, 0);
    k.license_code = col_text(stmt, 1);
    k.name = col_text(stmt, 2);
    k.order_id = col_text(stmt, 3);
    k.plan_id = sqlite3_column_int64(stmt, 4);
    k.public_key = col_text(stmt, 5);
    k.private_key = col_text(stmt, 6);
    k.preshared_key = col_text(stmt, 7);
    k.allocated_ip = col_text(stmt, 8);
    k.status = col_text(stmt, 9);
    k.created_at = sqlite3_column_int64(stmt, 10);
    k.expires_at = sqlite3_column_int64(stmt, 11);
    k.data_limit_bytes = sqlite3_column_int64(stmt, 12);
    k.download_limit_kbps = sqlite3_column_int(stmt, 13);
    k.upload_limit_kbps = sqlite3_column_int(stmt, 14);
    k.rx_bytes = sqlite3_column_int64(stmt, 15);
    k.tx_bytes = sqlite3_column_int64(stmt, 16);
    k.last_raw_rx = sqlite3_column_int64(stmt, 17);
    k.last_raw_tx = sqlite3_column_int64(stmt, 18);
    k.last_handshake = sqlite3_column_int64(stmt, 19);
    k.last_endpoint = col_text(stmt, 20);
    return k;
}

static constexpr const char* kSelectKeyCols =
    "SELECT id, license_code, name, order_id, plan_id, public_key, private_key, preshared_key, "
    "allocated_ip, status, created_at, expires_at, data_limit_bytes, download_limit_kbps, upload_limit_kbps, "
    "rx_bytes, tx_bytes, last_raw_rx, last_raw_tx, last_handshake, last_endpoint FROM vpn_keys ";

std::vector<VpnKey> Database::list_keys(const std::string& status_filter, const std::string& search) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string sql = std::string(kSelectKeyCols) + "WHERE 1=1 ";
    if (!status_filter.empty() && status_filter != "all") {
        sql += "AND status = ? ";
    }
    if (!search.empty()) {
        sql += "AND (name LIKE ? OR license_code LIKE ? OR order_id LIKE ? OR allocated_ip LIKE ?) ";
    }
    sql += "ORDER BY id DESC;";

    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr);
    int idx = 1;
    if (!status_filter.empty() && status_filter != "all") {
        sqlite3_bind_text(stmt, idx++, status_filter.c_str(), -1, SQLITE_TRANSIENT);
    }
    if (!search.empty()) {
        std::string like = "%" + search + "%";
        for (int i = 0; i < 4; ++i) {
            sqlite3_bind_text(stmt, idx++, like.c_str(), -1, SQLITE_TRANSIENT);
        }
    }

    std::vector<VpnKey> out;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        out.push_back(row_to_vpn_key(stmt));
    }
    sqlite3_finalize(stmt);
    return out;
}

PagedResult<VpnKey> Database::list_keys_paged(
    const std::string& status_filter,
    const std::string& search,
    int page,
    int page_size,
    int64_t after_id) {
    std::lock_guard<std::mutex> lock(mu_);
    page_size = std::clamp(page_size, 1, 200);
    page = std::max(1, page);

    const bool has_status = !status_filter.empty() && status_filter != "all";
    const bool has_search = !search.empty();

    std::string where = "WHERE 1=1 ";
    if (has_status) where += "AND status = ? ";
    if (has_search) {
        where += "AND (name LIKE ? OR license_code LIKE ? OR order_id LIKE ? OR allocated_ip LIKE ?) ";
    }

    auto bind_filters = [&](sqlite3_stmt* s, int& idx) {
        if (has_status) {
            sqlite3_bind_text(s, idx++, status_filter.c_str(), -1, SQLITE_TRANSIENT);
        }
        if (has_search) {
            std::string like = "%" + search + "%";
            for (int i = 0; i < 4; ++i) {
                sqlite3_bind_text(s, idx++, like.c_str(), -1, SQLITE_TRANSIENT);
            }
        }
    };

    PagedResult<VpnKey> res;
    res.page_size = page_size;

    std::string count_sql = "SELECT COUNT(*) FROM vpn_keys " + where + ";";
    sqlite3_stmt* cnt = nullptr;
    sqlite3_prepare_v2(db_, count_sql.c_str(), -1, &cnt, nullptr);
    int cidx = 1;
    bind_filters(cnt, cidx);
    if (sqlite3_step(cnt) == SQLITE_ROW) res.total = sqlite3_column_int64(cnt, 0);
    sqlite3_finalize(cnt);

    res.total_pages = std::max(1, static_cast<int>((res.total + page_size - 1) / page_size));
    res.page = std::min(page, res.total_pages);

    std::string sql = std::string(kSelectKeyCols) + where;
    if (after_id > 0) {
        // O(log N) keyset cursor pagination for deep traversal on multi-million row tables
        sql += "AND id < ? ORDER BY id DESC LIMIT ?;";
    } else {
        sql += "ORDER BY id DESC LIMIT ? OFFSET ?;";
    }

    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr);
    int idx = 1;
    bind_filters(stmt, idx);
    if (after_id > 0) {
        sqlite3_bind_int64(stmt, idx++, after_id);
        sqlite3_bind_int(stmt, idx++, page_size);
    } else {
        int64_t offset = static_cast<int64_t>(res.page - 1) * page_size;
        sqlite3_bind_int(stmt, idx++, page_size);
        sqlite3_bind_int64(stmt, idx++, offset);
    }

    res.items.reserve(static_cast<size_t>(page_size));
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        res.items.push_back(row_to_vpn_key(stmt));
    }
    sqlite3_finalize(stmt);
    return res;
}

std::vector<VpnKey> Database::list_active_keys() {
    return list_keys("active", "");
}

std::optional<VpnKey> Database::get_key(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string sql = std::string(kSelectKeyCols) + "WHERE id = ?;";
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr);
    sqlite3_bind_int64(stmt, 1, id);
    std::optional<VpnKey> res;
    if (sqlite3_step(stmt) == SQLITE_ROW) res = row_to_vpn_key(stmt);
    sqlite3_finalize(stmt);
    return res;
}

std::optional<VpnKey> Database::get_key_by_license(const std::string& license_code) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string sql = std::string(kSelectKeyCols) + "WHERE license_code = ?;";
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, license_code.c_str(), -1, SQLITE_TRANSIENT);
    std::optional<VpnKey> res;
    if (sqlite3_step(stmt) == SQLITE_ROW) res = row_to_vpn_key(stmt);
    sqlite3_finalize(stmt);
    return res;
}

std::optional<VpnKey> Database::get_key_by_pubkey(const std::string& public_key) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string sql = std::string(kSelectKeyCols) + "WHERE public_key = ?;";
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, public_key.c_str(), -1, SQLITE_TRANSIENT);
    std::optional<VpnKey> res;
    if (sqlite3_step(stmt) == SQLITE_ROW) res = row_to_vpn_key(stmt);
    sqlite3_finalize(stmt);
    return res;
}

std::string Database::allocate_next_ip(const std::string& subnet, const std::string& server_ip) {
    std::lock_guard<std::mutex> lock(mu_);
    auto slash = subnet.find('/');
    if (slash == std::string::npos) throw std::runtime_error("Invalid subnet CIDR: " + subnet);
    std::string net_str = subnet.substr(0, slash);
    int prefix = std::stoi(subnet.substr(slash + 1));
    if (prefix < 16 || prefix > 30) throw std::runtime_error("Unsupported CIDR prefix (use /16 to /30)");

    uint32_t mask = prefix == 0 ? 0 : (~uint32_t{0} << (32 - prefix));
    uint32_t network = ipv4_to_u32(net_str) & mask;
    uint32_t broadcast = network | (~mask);
    uint32_t srv_ip = ipv4_to_u32(server_ip);

    std::set<uint32_t> used;
    used.insert(network);
    used.insert(broadcast);
    used.insert(srv_ip);

    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, "SELECT allocated_ip FROM vpn_keys;", -1, &stmt, nullptr);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        try {
            used.insert(ipv4_to_u32(col_text(stmt, 0)));
        } catch (...) {}
    }
    sqlite3_finalize(stmt);

    for (uint32_t candidate = network + 2; candidate < broadcast; ++candidate) {
        if (used.find(candidate) == used.end()) {
            return u32_to_ipv4(candidate);
        }
    }
    throw std::runtime_error("No free IP addresses left in subnet " + subnet);
}

VpnKey Database::create_key(VpnKey key) {
    std::lock_guard<std::mutex> lock(mu_);
    if (key.created_at == 0) key.created_at = crypto::now_unix();
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_,
        "INSERT INTO vpn_keys (license_code, name, order_id, plan_id, public_key, private_key, preshared_key, "
        "allocated_ip, status, created_at, expires_at, data_limit_bytes, download_limit_kbps, upload_limit_kbps) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
        -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, key.license_code.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, key.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, key.order_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 4, key.plan_id);
    sqlite3_bind_text(stmt, 5, key.public_key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, key.private_key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, key.preshared_key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, key.allocated_ip.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, key.status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 10, key.created_at);
    sqlite3_bind_int64(stmt, 11, key.expires_at);
    sqlite3_bind_int64(stmt, 12, key.data_limit_bytes);
    sqlite3_bind_int(stmt, 13, key.download_limit_kbps);
    sqlite3_bind_int(stmt, 14, key.upload_limit_kbps);

    if (sqlite3_step(stmt) != SQLITE_DONE) {
        std::string err = sqlite3_errmsg(db_);
        sqlite3_finalize(stmt);
        throw std::runtime_error("Failed to create VPN key: " + err);
    }
    key.id = sqlite3_last_insert_rowid(db_);
    sqlite3_finalize(stmt);
    return key;
}

bool Database::update_key_status(int64_t id, const std::string& status) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, "UPDATE vpn_keys SET status = ? WHERE id = ?;", -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE) && (sqlite3_changes(db_) > 0);
    sqlite3_finalize(stmt);
    return ok;
}

bool Database::update_key_bandwidth(int64_t id, int download_limit_kbps, int upload_limit_kbps) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_, "UPDATE vpn_keys SET download_limit_kbps = ?, upload_limit_kbps = ? WHERE id = ?;",
        -1, &stmt, nullptr);
    sqlite3_bind_int(stmt, 1, download_limit_kbps);
    sqlite3_bind_int(stmt, 2, upload_limit_kbps);
    sqlite3_bind_int64(stmt, 3, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE) && (sqlite3_changes(db_) > 0);
    sqlite3_finalize(stmt);
    return ok;
}

bool Database::renew_key(int64_t id, int add_days, bool reset_traffic, std::optional<int64_t> new_data_limit) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, "SELECT expires_at, data_limit_bytes FROM vpn_keys WHERE id = ?;", -1, &stmt, nullptr);
    sqlite3_bind_int64(stmt, 1, id);
    if (sqlite3_step(stmt) != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return false;
    }
    int64_t cur_exp = sqlite3_column_int64(stmt, 0);
    int64_t cur_limit = sqlite3_column_int64(stmt, 1);
    sqlite3_finalize(stmt);

    int64_t now = crypto::now_unix();
    int64_t base = (cur_exp > now) ? cur_exp : now;
    int64_t next_exp = (add_days > 0) ? (base + static_cast<int64_t>(add_days) * 86400LL) : cur_exp;
    int64_t next_limit = new_data_limit.has_value() ? *new_data_limit : cur_limit;

    std::string sql = reset_traffic
        ? "UPDATE vpn_keys SET expires_at=?, data_limit_bytes=?, status='active', rx_bytes=0, tx_bytes=0, last_raw_rx=0, last_raw_tx=0 WHERE id=?;"
        : "UPDATE vpn_keys SET expires_at=?, data_limit_bytes=?, status='active' WHERE id=?;";

    sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr);
    sqlite3_bind_int64(stmt, 1, next_exp);
    sqlite3_bind_int64(stmt, 2, next_limit);
    sqlite3_bind_int64(stmt, 3, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE) && (sqlite3_changes(db_) > 0);
    sqlite3_finalize(stmt);
    return ok;
}

bool Database::delete_key(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, "DELETE FROM vpn_keys WHERE id = ?;", -1, &stmt, nullptr);
    sqlite3_bind_int64(stmt, 1, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE) && (sqlite3_changes(db_) > 0);
    sqlite3_finalize(stmt);
    return ok;
}

void Database::apply_runtime_stats(const std::vector<PeerRuntimeStats>& stats) {
    std::lock_guard<std::mutex> lock(mu_);
    exec_unlocked("BEGIN TRANSACTION;");
    try {
        for (const auto& st : stats) {
            sqlite3_stmt* sel = nullptr;
            sqlite3_prepare_v2(
                db_, "SELECT id, rx_bytes, tx_bytes, last_raw_rx, last_raw_tx FROM vpn_keys WHERE public_key = ?;",
                -1, &sel, nullptr);
            sqlite3_bind_text(sel, 1, st.public_key.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(sel) == SQLITE_ROW) {
                int64_t id = sqlite3_column_int64(sel, 0);
                int64_t rx_total = sqlite3_column_int64(sel, 1);
                int64_t tx_total = sqlite3_column_int64(sel, 2);
                int64_t last_rx = sqlite3_column_int64(sel, 3);
                int64_t last_tx = sqlite3_column_int64(sel, 4);
                sqlite3_finalize(sel);

                // Handle tunnel restart counter resets gracefully
                int64_t delta_rx = (st.rx_bytes >= last_rx) ? (st.rx_bytes - last_rx) : st.rx_bytes;
                int64_t delta_tx = (st.tx_bytes >= last_tx) ? (st.tx_bytes - last_tx) : st.tx_bytes;

                sqlite3_stmt* upd = nullptr;
                sqlite3_prepare_v2(
                    db_,
                    "UPDATE vpn_keys SET rx_bytes=?, tx_bytes=?, last_raw_rx=?, last_raw_tx=?, "
                    "last_handshake=CASE WHEN ? > last_handshake THEN ? ELSE last_handshake END, "
                    "last_endpoint=CASE WHEN ? != '' THEN ? ELSE last_endpoint END WHERE id=?;",
                    -1, &upd, nullptr);
                sqlite3_bind_int64(upd, 1, rx_total + delta_rx);
                sqlite3_bind_int64(upd, 2, tx_total + delta_tx);
                sqlite3_bind_int64(upd, 3, st.rx_bytes);
                sqlite3_bind_int64(upd, 4, st.tx_bytes);
                sqlite3_bind_int64(upd, 5, st.latest_handshake);
                sqlite3_bind_int64(upd, 6, st.latest_handshake);
                sqlite3_bind_text(upd, 7, st.endpoint.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(upd, 8, st.endpoint.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(upd, 9, id);
                sqlite3_step(upd);
                sqlite3_finalize(upd);
            } else {
                sqlite3_finalize(sel);
            }
        }
        exec_unlocked("COMMIT;");
    } catch (...) {
        exec_unlocked("ROLLBACK;");
        throw;
    }
}

std::vector<VpnKey> Database::find_keys_to_enforce(int64_t now_ts) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string sql = std::string(kSelectKeyCols) +
        "WHERE status = 'active' AND ("
        "(expires_at > 0 AND expires_at <= ?) OR "
        "(data_limit_bytes > 0 AND (rx_bytes + tx_bytes) >= data_limit_bytes)"
        ");";
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr);
    sqlite3_bind_int64(stmt, 1, now_ts);

    std::vector<VpnKey> out;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        out.push_back(row_to_vpn_key(stmt));
    }
    sqlite3_finalize(stmt);
    return out;
}

DashboardStats Database::get_dashboard_stats() {
    std::lock_guard<std::mutex> lock(mu_);
    DashboardStats d;
    int64_t online_cutoff = crypto::now_unix() - 180; // handshake within last 3 minutes
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_,
        "SELECT "
        "COUNT(*), "
        "SUM(CASE WHEN status='active' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN status='active' AND last_handshake >= ? THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN status='suspended' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN status IN ('expired','quota_exceeded') THEN 1 ELSE 0 END), "
        "COALESCE(SUM(rx_bytes), 0), "
        "COALESCE(SUM(tx_bytes), 0) "
        "FROM vpn_keys;",
        -1, &stmt, nullptr);
    sqlite3_bind_int64(stmt, 1, online_cutoff);
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        d.total_keys = sqlite3_column_int64(stmt, 0);
        d.active_keys = sqlite3_column_int64(stmt, 1);
        d.online_keys = sqlite3_column_int64(stmt, 2);
        d.suspended_keys = sqlite3_column_int64(stmt, 3);
        d.expired_keys = sqlite3_column_int64(stmt, 4);
        d.total_rx_bytes = sqlite3_column_int64(stmt, 5);
        d.total_tx_bytes = sqlite3_column_int64(stmt, 6);
    }
    sqlite3_finalize(stmt);
    return d;
}

std::vector<ApiKey> Database::list_api_keys() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<ApiKey> out;
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_, "SELECT id, name, key_prefix, key_hash, scopes, active, created_at, last_used_at FROM api_keys ORDER BY id DESC;",
        -1, &stmt, nullptr);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        ApiKey k;
        k.id = sqlite3_column_int64(stmt, 0);
        k.name = col_text(stmt, 1);
        k.key_prefix = col_text(stmt, 2);
        k.key_hash = col_text(stmt, 3);
        k.scopes = col_text(stmt, 4);
        k.active = sqlite3_column_int(stmt, 5) != 0;
        k.created_at = sqlite3_column_int64(stmt, 6);
        k.last_used_at = sqlite3_column_int64(stmt, 7);
        out.push_back(std::move(k));
    }
    sqlite3_finalize(stmt);
    return out;
}

PagedResult<ApiKey> Database::list_api_keys_paged(int page, int page_size) {
    std::lock_guard<std::mutex> lock(mu_);
    page_size = std::clamp(page_size, 1, 200);
    page = std::max(1, page);

    PagedResult<ApiKey> res;
    res.page_size = page_size;

    sqlite3_stmt* cnt = nullptr;
    sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM api_keys;", -1, &cnt, nullptr);
    if (sqlite3_step(cnt) == SQLITE_ROW) res.total = sqlite3_column_int64(cnt, 0);
    sqlite3_finalize(cnt);

    res.total_pages = std::max(1, static_cast<int>((res.total + page_size - 1) / page_size));
    res.page = std::min(page, res.total_pages);
    int64_t offset = static_cast<int64_t>(res.page - 1) * page_size;

    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_,
        "SELECT id, name, key_prefix, key_hash, scopes, active, created_at, last_used_at "
        "FROM api_keys ORDER BY id DESC LIMIT ? OFFSET ?;",
        -1, &stmt, nullptr);
    sqlite3_bind_int(stmt, 1, page_size);
    sqlite3_bind_int64(stmt, 2, offset);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        ApiKey k;
        k.id = sqlite3_column_int64(stmt, 0);
        k.name = col_text(stmt, 1);
        k.key_prefix = col_text(stmt, 2);
        k.key_hash = col_text(stmt, 3);
        k.scopes = col_text(stmt, 4);
        k.active = sqlite3_column_int(stmt, 5) != 0;
        k.created_at = sqlite3_column_int64(stmt, 6);
        k.last_used_at = sqlite3_column_int64(stmt, 7);
        res.items.push_back(std::move(k));
    }
    sqlite3_finalize(stmt);
    return res;
}

std::pair<ApiKey, std::string> Database::create_api_key(const std::string& name, const std::string& scopes) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string raw = crypto::generate_api_key();
    ApiKey k;
    k.name = name;
    k.key_prefix = raw.substr(0, 12);
    k.key_hash = crypto::sha256_hex(raw);
    k.scopes = scopes.empty() ? "keys:read,keys:write,plans:read" : scopes;
    k.active = true;
    k.created_at = crypto::now_unix();

    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_, "INSERT INTO api_keys (name, key_prefix, key_hash, scopes, active, created_at) VALUES (?, ?, ?, ?, 1, ?);",
        -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, k.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, k.key_prefix.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, k.key_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, k.scopes.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 5, k.created_at);
    if (sqlite3_step(stmt) != SQLITE_DONE) {
        std::string err = sqlite3_errmsg(db_);
        sqlite3_finalize(stmt);
        throw std::runtime_error("Failed to create API key: " + err);
    }
    k.id = sqlite3_last_insert_rowid(db_);
    sqlite3_finalize(stmt);
    return {k, raw};
}

bool Database::revoke_api_key(int64_t id) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, "UPDATE api_keys SET active = 0 WHERE id = ?;", -1, &stmt, nullptr);
    sqlite3_bind_int64(stmt, 1, id);
    bool ok = (sqlite3_step(stmt) == SQLITE_DONE) && (sqlite3_changes(db_) > 0);
    sqlite3_finalize(stmt);
    return ok;
}

std::optional<ApiKey> Database::authenticate_api_key(const std::string& raw_key) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string hash = crypto::sha256_hex(raw_key);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_, "SELECT id, name, key_prefix, key_hash, scopes, active, created_at, last_used_at FROM api_keys WHERE key_hash = ? AND active = 1;",
        -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, hash.c_str(), -1, SQLITE_TRANSIENT);
    std::optional<ApiKey> res;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        ApiKey k;
        k.id = sqlite3_column_int64(stmt, 0);
        k.name = col_text(stmt, 1);
        k.key_prefix = col_text(stmt, 2);
        k.key_hash = col_text(stmt, 3);
        k.scopes = col_text(stmt, 4);
        k.active = true;
        k.created_at = sqlite3_column_int64(stmt, 6);
        k.last_used_at = crypto::now_unix();
        res = k;
    }
    sqlite3_finalize(stmt);

    if (res.has_value()) {
        sqlite3_prepare_v2(db_, "UPDATE api_keys SET last_used_at = ? WHERE id = ?;", -1, &stmt, nullptr);
        sqlite3_bind_int64(stmt, 1, res->last_used_at);
        sqlite3_bind_int64(stmt, 2, res->id);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    return res;
}

void Database::add_audit_log(const std::string& actor, const std::string& action, const std::string& details) {
    std::lock_guard<std::mutex> lock(mu_);
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_, "INSERT INTO audit_logs (actor, action, details, created_at) VALUES (?, ?, ?, ?);",
        -1, &stmt, nullptr);
    sqlite3_bind_text(stmt, 1, actor.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, action.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, details.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 4, crypto::now_unix());
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
}

std::vector<AuditLogEntry> Database::list_audit_logs(int limit) {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<AuditLogEntry> out;
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(
        db_, "SELECT id, actor, action, details, created_at FROM audit_logs ORDER BY id DESC LIMIT ?;",
        -1, &stmt, nullptr);
    sqlite3_bind_int(stmt, 1, limit);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        AuditLogEntry e;
        e.id = sqlite3_column_int64(stmt, 0);
        e.actor = col_text(stmt, 1);
        e.action = col_text(stmt, 2);
        e.details = col_text(stmt, 3);
        e.created_at = sqlite3_column_int64(stmt, 4);
        out.push_back(std::move(e));
    }
    sqlite3_finalize(stmt);
    return out;
}

PagedResult<AuditLogEntry> Database::list_audit_logs_paged(const std::string& search, int page, int page_size) {
    std::lock_guard<std::mutex> lock(mu_);
    page_size = std::clamp(page_size, 1, 200);
    page = std::max(1, page);
    const bool has_search = !search.empty();

    std::string where = has_search ? "WHERE actor LIKE ? OR action LIKE ? OR details LIKE ? " : "";

    PagedResult<AuditLogEntry> res;
    res.page_size = page_size;

    std::string count_sql = "SELECT COUNT(*) FROM audit_logs " + where + ";";
    sqlite3_stmt* cnt = nullptr;
    sqlite3_prepare_v2(db_, count_sql.c_str(), -1, &cnt, nullptr);
    if (has_search) {
        std::string like = "%" + search + "%";
        for (int i = 1; i <= 3; ++i) sqlite3_bind_text(cnt, i, like.c_str(), -1, SQLITE_TRANSIENT);
    }
    if (sqlite3_step(cnt) == SQLITE_ROW) res.total = sqlite3_column_int64(cnt, 0);
    sqlite3_finalize(cnt);

    res.total_pages = std::max(1, static_cast<int>((res.total + page_size - 1) / page_size));
    res.page = std::min(page, res.total_pages);
    int64_t offset = static_cast<int64_t>(res.page - 1) * page_size;

    std::string sql = "SELECT id, actor, action, details, created_at FROM audit_logs " + where + "ORDER BY id DESC LIMIT ? OFFSET ?;";
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt, nullptr);
    int idx = 1;
    if (has_search) {
        std::string like = "%" + search + "%";
        for (int i = 0; i < 3; ++i) sqlite3_bind_text(stmt, idx++, like.c_str(), -1, SQLITE_TRANSIENT);
    }
    sqlite3_bind_int(stmt, idx++, page_size);
    sqlite3_bind_int64(stmt, idx++, offset);

    res.items.reserve(static_cast<size_t>(page_size));
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        AuditLogEntry e;
        e.id = sqlite3_column_int64(stmt, 0);
        e.actor = col_text(stmt, 1);
        e.action = col_text(stmt, 2);
        e.details = col_text(stmt, 3);
        e.created_at = sqlite3_column_int64(stmt, 4);
        res.items.push_back(std::move(e));
    }
    sqlite3_finalize(stmt);
    return res;
}

} // namespace awg
