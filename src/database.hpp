#pragma once

#include "config.hpp"
#include "models.hpp"

#include <sqlite3.h>

#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace awg {

class Database {
public:
    explicit Database(const std::string& path);
    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    void init_schema(const AppConfig& cfg);

    // Admin auth
    bool verify_admin(const std::string& username, const std::string& password);
    bool update_admin_password(const std::string& username, const std::string& new_password);

    // Server & AmneziaWG 2.0 Settings
    ServerSettings get_settings();
    void save_settings(const ServerSettings& s);

    // SMTP & 2FA Settings
    SmtpSettings get_smtp_settings();
    void save_smtp_settings(const SmtpSettings& s);

    // Plans
    std::vector<Plan> list_plans();
    PagedResult<Plan> list_plans_paged(int page = 1, int page_size = 25);
    std::optional<Plan> get_plan(int64_t id);
    Plan create_plan(const Plan& plan);
    bool update_plan(const Plan& plan);
    bool delete_plan(int64_t id);

    // VPN Keys (Peers)
    std::vector<VpnKey> list_keys(const std::string& status_filter = "", const std::string& search = "");
    PagedResult<VpnKey> list_keys_paged(
        const std::string& status_filter = "",
        const std::string& search = "",
        int page = 1,
        int page_size = 25,
        int64_t after_id = 0);
    std::vector<VpnKey> list_active_keys();
    std::optional<VpnKey> get_key(int64_t id);
    std::optional<VpnKey> get_key_by_license(const std::string& license_code);
    std::optional<VpnKey> get_key_by_pubkey(const std::string& public_key);
    VpnKey create_key(VpnKey key);
    bool update_key_status(int64_t id, const std::string& status);
    bool update_key_bandwidth(int64_t id, int download_limit_kbps, int upload_limit_kbps);
    bool renew_key(int64_t id, int add_days, bool reset_traffic, std::optional<int64_t> new_data_limit);
    bool delete_key(int64_t id);
    std::string allocate_next_ip(const std::string& subnet, const std::string& server_ip);

    // Traffic stats & enforcement
    void apply_runtime_stats(const std::vector<PeerRuntimeStats>& stats);
    std::vector<VpnKey> find_keys_to_enforce(int64_t now_ts);
    DashboardStats get_dashboard_stats();

    // Storefront API Keys
    std::vector<ApiKey> list_api_keys();
    PagedResult<ApiKey> list_api_keys_paged(int page = 1, int page_size = 25);
    std::pair<ApiKey, std::string> create_api_key(const std::string& name, const std::string& scopes);
    bool revoke_api_key(int64_t id);
    std::optional<ApiKey> authenticate_api_key(const std::string& raw_key);

    // Audit Logs
    void add_audit_log(const std::string& actor, const std::string& action, const std::string& details);
    std::vector<AuditLogEntry> list_audit_logs(int limit = 100);
    PagedResult<AuditLogEntry> list_audit_logs_paged(const std::string& search = "", int page = 1, int page_size = 50);

private:
    void exec_unlocked(const std::string& sql);
    VpnKey row_to_vpn_key(sqlite3_stmt* stmt);

    sqlite3* db_ = nullptr;
    std::mutex mu_;
};

} // namespace awg
