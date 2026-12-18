#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace awg {

struct ServerSettings {
    std::string interface_name = "awg0";
    std::string endpoint = "YOUR_SERVER_IP";
    int listen_port = 51820;
    std::string server_ip = "10.66.66.1";
    std::string subnet = "10.66.66.0/24";
    std::string dns = "1.1.1.1,1.0.0.1";
    int mtu = 1280;
    std::string server_private_key;
    std::string server_public_key;

    // AmneziaWG 2.0 Obfuscation Parameters
    int jc = 4;
    int jmin = 40;
    int jmax = 70;
    int s1 = 35;
    int s2 = 55;
    int s3 = 20;
    int s4 = 16;
    // H1-H4 support both single uint32 and AmneziaWG 2.0 "min-max" ranges
    std::string h1 = "100000001-199999999";
    std::string h2 = "200000001-299999999";
    std::string h3 = "300000001-399999999";
    std::string h4 = "400000001-499999999";
    // AmneziaWG 1.5/2.0 CPS protocol mimicry packets (optional)
    std::string i1;
    std::string i2;
    std::string i3;
    std::string i4;
    std::string i5;
};

struct Plan {
    int64_t id = 0;
    std::string name;
    std::string description;
    int duration_days = 30;
    int64_t data_limit_bytes = 0; // 0 = unlimited
    int download_limit_kbps = 0;  // 0 = unlimited
    int upload_limit_kbps = 0;    // 0 = unlimited
    double price_usd = 0.0;
    std::string currency = "USD"; // USD, MMK, THB
    bool active = true;
    int64_t created_at = 0;
};

struct VpnKey {
    int64_t id = 0;
    std::string license_code;     // Customer-facing code, e.g. AWG-XXXX-XXXX-XXXX
    std::string name;             // Label / customer email / order ref
    std::string order_id;         // Optional external storefront order ID
    int64_t plan_id = 0;
    std::string public_key;
    std::string private_key;
    std::string preshared_key;
    std::string allocated_ip;     // e.g. 10.66.66.2
    std::string status = "active"; // active, suspended, expired, quota_exceeded, revoked
    int64_t created_at = 0;
    int64_t expires_at = 0;       // 0 = never expires
    int64_t data_limit_bytes = 0; // 0 = unlimited
    int download_limit_kbps = 0;  // 0 = unlimited
    int upload_limit_kbps = 0;    // 0 = unlimited
    int64_t rx_bytes = 0;         // Cumulative total rx
    int64_t tx_bytes = 0;         // Cumulative total tx
    int64_t last_raw_rx = 0;      // Last observed kernel/go counter
    int64_t last_raw_tx = 0;
    int64_t last_handshake = 0;
    std::string last_endpoint;
};

struct ApiKey {
    int64_t id = 0;
    std::string name;
    std::string key_prefix;
    std::string key_hash;
    std::string scopes = "keys:read,keys:write,plans:read";
    bool active = true;
    int64_t created_at = 0;
    int64_t last_used_at = 0;
};

struct AuditLogEntry {
    int64_t id = 0;
    std::string actor;
    std::string action;
    std::string details;
    int64_t created_at = 0;
};

struct PeerRuntimeStats {
    std::string public_key;
    std::string endpoint;
    int64_t latest_handshake = 0;
    int64_t rx_bytes = 0;
    int64_t tx_bytes = 0;
};

struct SmtpSettings {
    std::string host;
    int port = 587;
    std::string username;
    std::string password;
    std::string from_email;
    std::string from_name = "Marrow:VPN";
    std::string security = "starttls"; // starttls, ssl, none
    bool twofa_enabled = false;
    std::string admin_email;
};

template <typename T>
struct PagedResult {
    std::vector<T> items;
    int64_t total = 0;
    int page = 1;
    int page_size = 25;
    int total_pages = 1;
};

struct DashboardStats {
    int64_t total_keys = 0;
    int64_t active_keys = 0;
    int64_t online_keys = 0;
    int64_t suspended_keys = 0;
    int64_t expired_keys = 0;
    int64_t total_rx_bytes = 0;
    int64_t total_tx_bytes = 0;
};

} // namespace awg
