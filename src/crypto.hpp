#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace awg::crypto {

struct WgKeyPair {
    std::string private_key; // Standard Base64 32-byte Curve25519 private key
    std::string public_key;  // Standard Base64 32-byte Curve25519 public key
};

// Must be called once at process startup (initializes libsodium)
void init();

// WireGuard / AmneziaWG Curve25519 keypair & PSK via libsodium
WgKeyPair generate_wg_keypair();
std::string generate_preshared_key();

// Unbiased random identifiers via libsodium CSPRNG
std::string generate_license_code();
std::string generate_api_key();
uint32_t random_range(uint32_t min_val, uint32_t max_val);

// Hashing & Argon2id password hashing via libsodium
std::string sha256_hex(const std::string& input);
std::string hash_password(const std::string& password);
bool verify_password(const std::string& password, const std::string& stored_hash);

// Standards-compliant JWT signing & verification via Thalhammer/jwt-cpp
std::string create_jwt(const std::string& username, const std::string& secret, int ttl_seconds = 86400);
std::optional<std::string> verify_jwt(const std::string& token, const std::string& secret);

int64_t now_unix();

} // namespace awg::crypto
