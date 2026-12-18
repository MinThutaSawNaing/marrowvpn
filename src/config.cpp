#include "config.hpp"

#include <algorithm>
#include <cstdlib>

namespace awg {

namespace {
std::string get_env_str(const char* name, const std::string& fallback) {
    const char* v = std::getenv(name);
    if (!v || *v == '\0') return fallback;
    return std::string(v);
}

int get_env_int(const char* name, int fallback) {
    const char* v = std::getenv(name);
    if (!v || *v == '\0') return fallback;
    try {
        return std::stoi(v);
    } catch (...) {
        return fallback;
    }
}

bool get_env_bool(const char* name, bool fallback) {
    const char* v = std::getenv(name);
    if (!v || *v == '\0') return fallback;
    std::string s(v);
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    return (s == "1" || s == "true" || s == "yes" || s == "on");
}
} // namespace

AppConfig AppConfig::from_env() {
    AppConfig c;
    c.port = get_env_int("PORT", 8080);
    c.db_path = get_env_str("DB_PATH", "/data/portal.db");
    c.web_root = get_env_str("WEB_ROOT", "/opt/awg-portal/web");
    c.scripts_dir = get_env_str("SCRIPTS_DIR", "/opt/awg-portal/scripts");

    c.admin_username = get_env_str("ADMIN_USERNAME", "admin");
    c.admin_password = get_env_str("ADMIN_PASSWORD", "changeme123");
    c.jwt_secret = get_env_str("JWT_SECRET", "change-this-to-a-long-random-secret");

    c.default_interface = get_env_str("AWG_INTERFACE", "awg0");
    c.default_endpoint = get_env_str("AWG_ENDPOINT", "YOUR_SERVER_IP");
    c.default_port = get_env_int("AWG_PORT", 51820);
    c.default_server_ip = get_env_str("AWG_SERVER_IP", "10.66.66.1");
    c.default_subnet = get_env_str("AWG_SUBNET", "10.66.66.0/24");
    c.default_dns = get_env_str("AWG_DNS", "1.1.1.1,1.0.0.1");

    c.mock_mode = get_env_bool("MOCK_MODE", false);
    return c;
}

} // namespace awg
