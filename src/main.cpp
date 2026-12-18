#include "amneziawg.hpp"
#include "api.hpp"
#include "config.hpp"
#include "crypto.hpp"
#include "database.hpp"
#include "updater.hpp"

#include <csignal>
#include <iostream>

namespace {
awg::CrowApp* g_app = nullptr;

void handle_signal(int) {
    if (g_app) g_app->stop();
}
} // namespace

int main() {
    try {
        awg::crypto::init();
        auto cfg = awg::AppConfig::from_env();
        if (!cfg.mock_mode && cfg.jwt_secret == "change-this-to-a-long-random-secret") {
            std::cerr << "[Security Warning] Using default JWT_SECRET! Set a strong random JWT_SECRET in .env.\n";
        }
        std::cout << "[Boot] Initializing SQLite database at " << cfg.db_path << "\n";
        awg::Database db(cfg.db_path);
        db.init_schema(cfg);

        awg::AmneziaWgEngine engine(db, cfg.mock_mode);
        engine.start_interface();
        engine.start_enforcer();

        awg::AmneziaWgUpdater updater(cfg.scripts_dir, cfg.mock_mode);

        awg::CrowApp app;
        g_app = &app;

        auto& cors = app.get_middleware<crow::CORSHandler>();
        cors.global()
            .headers("Authorization", "Content-Type", "X-API-Key")
            .methods(
                crow::HTTPMethod::Get,
                crow::HTTPMethod::Post,
                crow::HTTPMethod::Put,
                crow::HTTPMethod::Delete,
                crow::HTTPMethod::Options);

        awg::register_routes(app, cfg, db, engine, updater);

        std::signal(SIGINT, handle_signal);
        std::signal(SIGTERM, handle_signal);

        std::cout << "[Boot] Crow Management Portal listening on 0.0.0.0:" << cfg.port << "\n";
        app.port(static_cast<uint16_t>(cfg.port)).multithreaded().run();

        engine.stop_enforcer();
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[Fatal] " << ex.what() << "\n";
        return 1;
    }
}
