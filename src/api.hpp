#pragma once

#include "amneziawg.hpp"
#include "config.hpp"
#include "database.hpp"
#include "security.hpp"
#include "updater.hpp"

#include <crow.h>
#include <crow/middlewares/cors.h>

namespace awg {

using CrowApp = crow::App<crow::CORSHandler, SecurityMiddleware>;

void register_routes(
    CrowApp& app,
    const AppConfig& cfg,
    Database& db,
    AmneziaWgEngine& engine,
    AmneziaWgUpdater& updater);

} // namespace awg
