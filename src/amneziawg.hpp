#pragma once

#include "database.hpp"
#include "models.hpp"

#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace awg {

struct CmdResult {
    int exit_code = -1;
    std::string output;
};

// Safe subprocess execution without invoking /bin/sh (prevents command injection)
CmdResult run_exec(const std::vector<std::string>& args);

class AmneziaWgEngine {
public:
    AmneziaWgEngine(Database& db, bool mock_mode);
    ~AmneziaWgEngine();

    // Bring up interface and sync all active peers from DB
    bool start_interface();
    bool restart_interface();
    bool is_interface_up();

    // Live peer operations (zero-downtime)
    bool add_peer_live(const VpnKey& key);
    bool remove_peer_live(const std::string& public_key);
    bool sync_bandwidth_limits();

    // Config generators (AmneziaWG 2.0)
    std::string generate_server_config(const ServerSettings& s, const std::vector<VpnKey>& active_keys) const;
    std::string generate_client_config(const ServerSettings& s, const VpnKey& key) const;

    // Randomize safe AmneziaWG 2.0 obfuscation parameters (non-overlapping H1-H4 ranges)
    static void randomize_obfuscation(ServerSettings& s);

    // Collect runtime stats from `awg show <iface> dump`
    std::vector<PeerRuntimeStats> poll_runtime_stats();

    // Background monitor & expiry/quota enforcer
    void start_enforcer();
    void stop_enforcer();

private:
    bool write_server_config_file(const ServerSettings& s, const std::vector<VpnKey>& active_keys);
    bool sync_bandwidth_limits_unlocked(const ServerSettings& s, const std::vector<VpnKey>& active_keys);
    void enforcer_loop();

    Database& db_;
    bool mock_mode_;
    std::mutex iface_mu_;
    std::atomic<bool> running_{false};
    std::thread enforcer_thread_;
};

} // namespace awg
