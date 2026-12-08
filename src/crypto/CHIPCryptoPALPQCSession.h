/*
 *    Copyright (c) 2026 Post-Quantum Crypto Integration
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 */

#pragma once

#include "CHIPCryptoPALPQC.h"
#include <lib/core/CHIPError.h>
#include <lib/support/Span.h>

namespace chip {
namespace Crypto {

/**
 * @brief Early hybrid-secret scaffolding. CombineHybridSecrets() / HybridSharedSecret are NOT used:
 * CASE mixes secrets with CASESession::MixKyberSharedSecretIntoMainSecret() (SHA-256(ECDH || ML-KEM),
 * 32 B), and PASE uses the ML-KEM secret as the HKDF salt. Only IsPQCEnabled() is meaningful.
 */

/**
 * @brief Hybrid shared secret combining ECDH (32 bytes) + ML-KEM (32 bytes)
 */
struct HybridSharedSecret
{
    static constexpr size_t ECDH_SECRET_SIZE = 32;
    static constexpr size_t KYBER_SECRET_SIZE = 32;
    static constexpr size_t TOTAL_SIZE = ECDH_SECRET_SIZE + KYBER_SECRET_SIZE; // 64 bytes
    
    uint8_t bytes[TOTAL_SIZE];
};

/**
 * @brief Hybrid public key material: ECDH public key + ML-KEM public key
 */
struct HybridPublicKey
{
    static constexpr size_t ECDH_PUBKEY_SIZE = 65;      // P-256 uncompressed
    static constexpr size_t KYBER_PUBKEY_SIZE = kKyber_PublicKey_Length;
    static constexpr size_t TOTAL_SIZE = ECDH_PUBKEY_SIZE + KYBER_PUBKEY_SIZE; // 865 bytes at ML-KEM-512
    
    uint8_t bytes[TOTAL_SIZE];
};

/**
 * @brief Check if PQC mode is enabled at runtime
 */
bool IsPQCEnabled();

/**
 * @brief Combine ECDH secret and ML-KEM secret into hybrid secret
 */
CHIP_ERROR CombineHybridSecrets(const uint8_t * ecdhSecret, size_t ecdhSecretLen,
                                 const uint8_t * kyberSecret, size_t kyberSecretLen,
                                 HybridSharedSecret & outHybridSecret);

/**
 * @brief Extract ECDH public key from hybrid public key
 */
const uint8_t * GetECDHPublicKeyFromHybrid(const HybridPublicKey & hybridKey);

/**
 * @brief Extract ML-KEM public key from hybrid public key
 */
const uint8_t * GetKyberPublicKeyFromHybrid(const HybridPublicKey & hybridKey);

} // namespace Crypto
} // namespace chip
