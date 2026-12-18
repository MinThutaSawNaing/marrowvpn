#include "updater.hpp"
#include "amneziawg.hpp"
#include "crypto.hpp"

#include <crow/json.h>
#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <fstream>
#include <sstream>

namespace awg {

AmneziaWgUpdater::AmneziaWgUpdater(std::string scripts_dir, bool mock_mode)
    : scripts_dir_(std::move(scripts_dir)), mock_mode_(mock_mode) {
    state_.installed_go_version = read_file_trimmed("/etc/amnezia/awg_go_version");
    state_.installed_tools_version = read_file_trimmed("/etc/amnezia/awg_tools_version");
    if (state_.installed_go_version.empty()) state_.installed_go_version = "unknown";
    if (state_.installed_tools_version.empty()) state_.installed_tools_version = "unknown";
}

AmneziaWgUpdater::~AmneziaWgUpdater() {
    if (worker_.joinable()) worker_.join();
}

std::string AmneziaWgUpdater::read_file_trimmed(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) return "";
    std::string s;
    std::getline(ifs, s);
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ')) s.pop_back();
    return s;
}

std::string AmneziaWgUpdater::fetch_github_head_sha(const std::string& repo) {
    std::string url = "https://api.github.com/repos/" + repo + "/commits/master";
    auto res = run_exec({"curl", "-sSL", "--max-time", "8", "-H", "User-Agent: awg-portal-updater", url});
    if (res.exit_code != 0 || res.output.empty()) return "";
    auto json = crow::json::load(res.output);
    if (!json || !json.has("sha")) return "";
    std::string sha = std::string(json["sha"].s());
    return sha.size() >= 7 ? sha.substr(0, 7) : sha;
}

void AmneziaWgUpdater::append_log(const std::string& line) {
    std::lock_guard<std::mutex> lock(mu_);
    state_.log += line;
    if (state_.log.size() > 32768) {
        state_.log = state_.log.substr(state_.log.size() - 24576);
    }
}

AmneziaWgVersionStatus AmneziaWgUpdater::get_status(bool refresh_upstream) {
    std::string latest_go, latest_tools;
    if (refresh_upstream && !mock_mode_) {
        latest_go = fetch_github_head_sha("amnezia-vpn/amneziawg-go");
        latest_tools = fetch_github_head_sha("amnezia-vpn/amneziawg-tools");
    }

    std::lock_guard<std::mutex> lock(mu_);
    std::string cur_go = read_file_trimmed("/etc/amnezia/awg_go_version");
    std::string cur_tools = read_file_trimmed("/etc/amnezia/awg_tools_version");
    if (!cur_go.empty()) state_.installed_go_version = cur_go;
    if (!cur_tools.empty()) state_.installed_tools_version = cur_tools;

    if (refresh_upstream) {
        if (mock_mode_) {
            state_.latest_go_version = "mock-latest";
            state_.latest_tools_version = "mock-latest";
        } else {
            if (!latest_go.empty()) state_.latest_go_version = latest_go;
            if (!latest_tools.empty()) state_.latest_tools_version = latest_tools;
        }
        state_.last_checked_at = crypto::now_unix();
    }

    state_.updating = updating_.load();
    state_.update_available =
        (!state_.latest_go_version.empty() && state_.latest_go_version != state_.installed_go_version) ||
        (!state_.latest_tools_version.empty() && state_.latest_tools_version != state_.installed_tools_version);
    return state_;
}

bool AmneziaWgUpdater::trigger_update(std::function<void(bool)> on_finished) {
    if (updating_.exchange(true)) {
        return false; // Already updating
    }

    if (worker_.joinable()) worker_.join();

    {
        std::lock_guard<std::mutex> lock(mu_);
        state_.updating = true;
        state_.last_status = "updating";
        state_.log = "[Updater] Starting one-click AmneziaWG update...\n";
    }

    worker_ = std::thread([this, cb = std::move(on_finished)]() {
        bool ok = false;
        if (mock_mode_) {
            append_log("[Updater] MOCK_MODE: Simulating clone & build of latest amneziawg-go and amneziawg-tools...\n");
            std::this_thread::sleep_for(std::chrono::seconds(2));
            append_log("[Updater] MOCK_MODE: Update completed successfully.\n");
            ok = true;
        } else {
#ifdef _WIN32
            append_log("[Updater] Native Linux updater requires Docker/Linux host.\n");
            ok = false;
#else
            std::string script = scripts_dir_ + "/update_amneziawg.sh";
            int pipefd[2];
            if (pipe(pipefd) == 0) {
                pid_t pid = fork();
                if (pid == 0) {
                    close(pipefd[0]);
                    dup2(pipefd[1], STDOUT_FILENO);
                    dup2(pipefd[1], STDERR_FILENO);
                    close(pipefd[1]);
                    execl("/bin/bash", "bash", script.c_str(), nullptr);
                    _exit(127);
                } else if (pid > 0) {
                    close(pipefd[1]);
                    char buf[1024];
                    ssize_t n = 0;
                    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
                        append_log(std::string(buf, static_cast<size_t>(n)));
                    }
                    close(pipefd[0]);
                    int status = 0;
                    waitpid(pid, &status, 0);
                    ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
                } else {
                    close(pipefd[0]);
                    close(pipefd[1]);
                    append_log("[Updater] ERROR: fork() failed.\n");
                }
            }
#endif
        }

        if (ok && cb) {
            append_log("[Updater] Reloading AmneziaWG tunnel with active peers...\n");
            cb(true);
            append_log("[Updater] Tunnel reload complete.\n");
        } else if (cb) {
            cb(false);
        }

        {
            std::lock_guard<std::mutex> lock(mu_);
            state_.updating = false;
            state_.last_status = ok ? "success" : "failed";
            if (ok) {
                state_.last_updated_at = crypto::now_unix();
                std::string cur_go = read_file_trimmed("/etc/amnezia/awg_go_version");
                std::string cur_tools = read_file_trimmed("/etc/amnezia/awg_tools_version");
                if (!cur_go.empty()) state_.installed_go_version = cur_go;
                if (!cur_tools.empty()) state_.installed_tools_version = cur_tools;
                state_.update_available = false;
            }
        }
        updating_.store(false);
    });

    return true;
}

} // namespace awg
