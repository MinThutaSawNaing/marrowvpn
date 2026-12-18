cmake_minimum_required(VERSION 3.20)
project(amneziawg_portal VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)

# libsodium (supports vcpkg CONFIG, direct find_library on Windows/conda, and pkg-config on Linux)
find_package(unofficial-sodium CONFIG QUIET)
if(unofficial-sodium_FOUND)
    set(SODIUM_TARGET unofficial-sodium::sodium)
else()
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
        set(SODIUM_TARGET PkgConfig::SODIUM)
    else()
        find_path(SODIUM_INCLUDE_DIR sodium.h REQUIRED)
        find_library(SODIUM_LIBRARY NAMES libsodium sodium REQUIRED)
        add_library(sodium_imported UNKNOWN IMPORTED)
        set_target_properties(sodium_imported PROPERTIES
            IMPORTED_LOCATION "${SODIUM_LIBRARY}"
            INTERFACE_INCLUDE_DIRECTORIES "${SODIUM_INCLUDE_DIR}"
        )
        set(SODIUM_TARGET sodium_imported)
    endif()
endif()

include(FetchContent)

# Battle-tested open-source JWT library (Thalhammer/jwt-cpp)
find_package(jwt-cpp CONFIG QUIET)
if(NOT jwt-cpp_FOUND)
    FetchContent_Declare(
        jwt-cpp
        GIT_REPOSITORY https://github.com/Thalhammer/jwt-cpp.git
        GIT_TAG v0.7.3
        GIT_SHALLOW TRUE
    )
    set(JWT_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(JWT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(jwt-cpp)
endif()

# Crow (header-only) and standalone Asio
find_package(Crow CONFIG QUIET)
if(NOT Crow_FOUND)
    FetchContent_Declare(
        asio
        GIT_REPOSITORY https://github.com/chriskohlhoff/asio.git
        GIT_TAG asio-1-30-2
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(asio)

    FetchContent_Declare(
        Crow
        GIT_REPOSITORY https://github.com/CrowCpp/Crow.git
        GIT_TAG v1.2.1.2
        GIT_SHALLOW TRUE
    )
    set(CROW_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(CROW_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(CROW_AMALGAMATE OFF CACHE BOOL "" FORCE)
    set(ASIO_INCLUDE_DIR "${asio_SOURCE_DIR}/asio/include" CACHE PATH "" FORCE)
    FetchContent_MakeAvailable(Crow)
endif()

add_executable(awg_portal
    src/main.cpp
    src/config.cpp
    src/crypto.cpp
    src/database.cpp
    src/amneziawg.cpp
    src/updater.cpp
    src/security.cpp
    src/smtp.cpp
    src/api.cpp
)

target_include_directories(awg_portal PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if(DEFINED asio_SOURCE_DIR)
    target_include_directories(awg_portal PRIVATE "${asio_SOURCE_DIR}/asio/include")
endif()

find_package(ZLIB QUIET)

target_compile_definitions(awg_portal PRIVATE
    ASIO_STANDALONE
    $<$<BOOL:${ZLIB_FOUND}>:CROW_ENABLE_COMPRESSION>
    $<$<PLATFORM_ID:Windows>:_WIN32_WINNT=0x0A00>
    $<$<PLATFORM_ID:Windows>:NOMINMAX>
    $<$<PLATFORM_ID:Windows>:WIN32_LEAN_AND_MEAN>
)

target_link_libraries(awg_portal PRIVATE
    Crow::Crow
    jwt-cpp::jwt-cpp
    ${SODIUM_TARGET}
    OpenSSL::SSL
    OpenSSL::Crypto
    SQLite::SQLite3
    Threads::Threads
)

if(ZLIB_FOUND)
    target_link_libraries(awg_portal PRIVATE ZLIB::ZLIB)
endif()

if(WIN32)
    target_link_libraries(awg_portal PRIVATE ws2_32 mswsock)
endif()
