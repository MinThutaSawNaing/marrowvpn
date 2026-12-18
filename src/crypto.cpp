#include "crypto.hpp"

#include <jwt-cpp/traits/kazuho-picojson/defaults.h>
#include <sodium.h>

#include <array>
#include <chrono>
#include <stdexcept>
#include <string>

namespace awg::crypto {

namespace {
constexpr const char* kJwtIssuer = "awg-portal";

std::string sodium_to_base64(const uint8_t* data, size_t len) {
    size_t max_len = sodium_base64_encoded_len(len, sodium_base64_VARIANT_ORIGINAL);
    std::string out(max_len, '\0');
    sodium_bin2base64(out.data(), out.size(), data, len, sodium_base64_VARIANT_ORIGINAL);
    out.resize(std::char_traits<char>::length(out.c_str()));
    return out;
}

std::string sodium_to_hex(const uint8_t* data, size_t len) {
    std::string out(len * 2 + 1, '\0');
    sodium_bin2hex(out.data(), out.size(), data, len);
    out.resize(len * 2);
    return out;
}
} // namespace

void init() {
    if (sodium_init() < 0) {
        throw std::runtime_error("Failed to initialize libsodium");
    }
}

int64_t now_unix() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

uint32_t random_range(uint32_t min_val, uint32_t max_val) {
    if (max_val <= min_val) return min_val;
    uint32_t span = max_val - min_val + 1;
    return min_val + randombytes_uniform(span);
}

WgKeyPair generate_wg_keypair() {
    std::array<uint8_t, crypto_scalarmult_curve25519_SCALARBYTES> priv{};
    std::array<uint8_t, crypto_scalarmult_curve25519_BYTES> pub{};

    randombytes_buf(priv.data(), priv.size());
    // Clamp per RFC 7748 / WireGuard specification
    priv[0] &= 248;
    priv[31] &= 127;
    priv[31] |= 64;

    if (crypto_scalarmult_curve25519_base(pub.data(), priv.data()) != 0) {
        sodium_memzero(priv.data(), priv.size());
        throw std::runtime_error("libsodium crypto_scalarmult_curve25519_base failed");
    }

    WgKeyPair pair;
    pair.private_key = sodium_to_base64(priv.data(), priv.size());
    pair.public_key = sodium_to_base64(pub.data(), pub.size());
    sodium_memzero(priv.data(), priv.size());
    return pair;
}

std::string generate_preshared_key() {
    std::array<uint8_t, 32> buf{};
    randombytes_buf(buf.data(), buf.size());
    std::string out = sodium_to_base64(buf.data(), buf.size());
    sodium_memzero(buf.data(), buf.size());
    return out;
}

std::string generate_license_code() {
    static constexpr char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    constexpr uint32_t alpha_len = sizeof(alphabet) - 1;
    std::string code = "AWG-";
    for (int i = 0; i < 12; ++i) {
        if (i > 0 && i % 4 == 0) code.push_back('-');
        code.push_back(alphabet[randombytes_uniform(alpha_len)]);
    }
    return code;
}

std::string generate_api_key() {
    std::array<uint8_t, 32> rnd{};
    randombytes_buf(rnd.data(), rnd.size());
    std::string key = "awgk_" + sodium_to_hex(rnd.data(), rnd.size());
    sodium_memzero(rnd.data(), rnd.size());
    return key;
}

std::string sha256_hex(const std::string& input) {
    std::array<uint8_t, crypto_hash_sha256_BYTES> hash{};
    crypto_hash_sha256(hash.data(), reinterpret_cast<const unsigned char*>(input.data()), input.size());
    return sodium_to_hex(hash.data(), hash.size());
}

std::string hash_password(const std::string& password) {
    // Audited Argon2id via libsodium (automatically handles salt & parameters)
    char hashed[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(
            hashed,
            password.c_str(),
            password.size(),
            crypto_pwhash_OPSLIMIT_INTERACTIVE,
            crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        throw std::runtime_error("libsodium crypto_pwhash_str failed (out of memory)");
    }
    std::string out(hashed);
    sodium_memzero(hashed, sizeof(hashed));
    return out;
}

bool verify_password(const std::string& password, const std::string& stored_hash) {
    return crypto_pwhash_str_verify(stored_hash.c_str(), password.c_str(), password.size()) == 0;
}

std::string create_jwt(const std::string& username, const std::string& secret, int ttl_seconds) {
    auto now = std::chrono::system_clock::now();
    return jwt::create()
        .set_type("JWT")
        .set_issuer(kJwtIssuer)
        .set_subject(username)
        .set_issued_at(now)
        .set_expires_at(now + std::chrono::seconds{ttl_seconds})
        .sign(jwt::algorithm::hs256{secret});
}

std::optional<std::string> verify_jwt(const std::string& token, const std::string& secret) {
    try {
        auto decoded = jwt::decode(token);
        auto verifier = jwt::verify()
            .allow_algorithm(jwt::algorithm::hs256{secret})
            .with_issuer(kJwtIssuer);
        verifier.verify(decoded);
        if (!decoded.has_subject()) return std::nullopt;
        return decoded.get_subject();
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace awg::crypto
