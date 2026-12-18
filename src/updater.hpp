#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace awg {

struct AmneziaWgVersionStatus {
    std::string installed_go_version;
    std::string installed_tools_version;
    std::string latest_go_version;
    std::string latest_tools_version;
    bool update_available = false;
    bool updating = false;
    std::string last_status = "idle"; // idle, updating, success, failed
    int64_t last_checked_at = 0;
    int64_t last_updated_at = 0;
    std::string log;
};

class AmneziaWgUpdater {
public:
    AmneziaWgUpdater(std::string scripts_dir, bool mock_mode);
    ~AmneziaWgUpdater();

    AmneziaWgVersionStatus get_status(bool refresh_upstream = false);
    bool trigger_update(std::function<void(bool)> on_finished);

private:
    std::string read_file_trimmed(const std::string& path);
    std::string fetch_github_head_sha(const std::string& repo);
    void append_log(const std::string& line);

    std::string scripts_dir_;
    bool mock_mode_;
    std::mutex mu_;
    AmneziaWgVersionStatus state_;
    std::atomic<bool> updating_{false};
    std::thread worker_;
};

} // namespace awg
