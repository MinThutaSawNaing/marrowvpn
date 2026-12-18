#pragma once

#include <string>

namespace awg {

struct AppConfig {
    int port = 8080;
    std::string db_path = "/data/portal.db";
    std::string web_root = "/opt/awg-portal/web";
    std::string scripts_dir = "/opt/awg-portal/scripts";

    std::string admin_username = "admin";
    std::string admin_password = "changeme123";
    std::string jwt_secret = "change-this-to-a-long-random-secret";

    std::string default_interface = "awg0";
    std::string default_endpoint = "YOUR_SERVER_IP";
    int default_port = 51820;
    std::string default_server_ip = "10.66.66.1";
    std::string default_subnet = "10.66.66.0/24";
    std::string default_dns = "1.1.1.1,1.0.0.1";

    bool mock_mode = false;

    static AppConfig from_env();
};

} // namespace awg
