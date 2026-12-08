/*
 *    Copyright (c) 2026
 *    ML-KEM / ML-DSA wrappers for the hybrid PQC handshake (PASE/CASE).
 *    Backed by the OQS-API shim in third_party/oqs (PQClean / mlkem-opt ML-KEM,
 *    mldsa-native ML-DSA); without HAVE_OQS every call returns UNSUPPORTED.
 */

#pragma once

#include "CHIPCryptoPAL.h"

namespace chip {
namespace Crypto {

// Level is selected at build time: GN args chip_pqc_kyber_k (2/3/4) and
// chip_pqc_dilithium_mode (2/3/5). Must match third_party/oqs/include/oqs/oqs.h
// (checked by static_assert in CHIPCryptoPALPQC.cpp).
#ifndef CHIP_PQC_KYBER_K
#define CHIP_PQC_KYBER_K 2
#endif
#ifndef CHIP_PQC_DILITHIUM_MODE
#define CHIP_PQC_DILITHIUM_MODE 2
#endif

#if CHIP_PQC_KYBER_K == 2
#define CHIP_PQC_KYBER_NAME "ML-KEM-512"
inline constexpr size_t kKyber_PublicKey_Length  = 800;
inline constexpr size_t kKyber_PrivateKey_Length = 1632;
inline constexpr size_t kKyber_Ciphertext_Length = 768;
#elif CHIP_PQC_KYBER_K == 3
#define CHIP_PQC_KYBER_NAME "ML-KEM-768"
inline constexpr size_t kKyber_PublicKey_Length  = 1184;
inline constexpr size_t kKyber_PrivateKey_Length = 2400;
inline constexpr size_t kKyber_Ciphertext_Length = 1088;
#elif CHIP_PQC_KYBER_K == 4
#define CHIP_PQC_KYBER_NAME "ML-KEM-1024"
inline constexpr size_t kKyber_PublicKey_Length  = 1568;
inline constexpr size_t kKyber_PrivateKey_Length = 3168;
inline constexpr size_t kKyber_Ciphertext_Length = 1568;
#else
#error "CHIP_PQC_KYBER_K must be 2, 3 or 4"
#endif
inline constexpr size_t kKyber_SharedSecret_Length = 32;

#if CHIP_PQC_DILITHIUM_MODE == 2
#define CHIP_PQC_DILITHIUM_NAME "ML-DSA-44"
inline constexpr size_t kDilithium_PublicKey_Length  = 1312;
inline constexpr size_t kDilithium_PrivateKey_Length = 2560;
inline constexpr size_t kDilithium_Signature_Length  = 2420;
#elif CHIP_PQC_DILITHIUM_MODE == 3
#define CHIP_PQC_DILITHIUM_NAME "ML-DSA-65"
inline constexpr size_t kDilithium_PublicKey_Length  = 1952;
inline constexpr size_t kDilithium_PrivateKey_Length = 4032;
inline constexpr size_t kDilithium_Signature_Length  = 3309;
#elif CHIP_PQC_DILITHIUM_MODE == 5
#define CHIP_PQC_DILITHIUM_NAME "ML-DSA-87"
inline constexpr size_t kDilithium_PublicKey_Length  = 2592;
inline constexpr size_t kDilithium_PrivateKey_Length = 4896;
inline constexpr size_t kDilithium_Signature_Length  = 4627;
#else
#error "CHIP_PQC_DILITHIUM_MODE must be 2, 3 or 5"
#endif

inline constexpr size_t kDilithium_Seed_Length = 32; // FIPS 204 xi

using KyberSharedSecret = SensitiveDataBuffer<kKyber_SharedSecret_Length>;
using DilithiumSignature = SensitiveDataBuffer<kDilithium_Signature_Length>;

class KyberPublicKey
{
public:
    KyberPublicKey() = default;
    constexpr size_t Length() const { return kKyber_PublicKey_Length; }
    const uint8_t * ConstBytes() const { return mBytes; }
    uint8_t * Bytes() { return mBytes; }
    CHIP_ERROR SetBytes(const uint8_t * data, size_t len);

private:
    uint8_t mBytes[kKyber_PublicKey_Length];
};

class KyberKeypair
{
public:
    KyberKeypair() = default;
    ~KyberKeypair() { Clear(); }

    // Generate or initialize keypair
    CHIP_ERROR Initialize();

    // Encapsulate to a public key: produce ciphertext and shared secret
    CHIP_ERROR Encapsulate(const KyberPublicKey & pub, uint8_t * ciphertext, size_t ciphertext_len,
                           KyberSharedSecret & out_secret) const;

    // Decapsulate: recover shared secret from ciphertext
    CHIP_ERROR Decapsulate(const uint8_t * ciphertext, size_t ciphertext_len, KyberSharedSecret & out_secret) const;

    CHIP_ERROR Pubkey(KyberPublicKey & out_pub) const;

    void Clear();

private:
    uint8_t mPrivate[kKyber_PrivateKey_Length];
    uint8_t mPublic[kKyber_PublicKey_Length];
};

class DilithiumPublicKey
{
public:
    DilithiumPublicKey() = default;
    constexpr size_t Length() const { return kDilithium_PublicKey_Length; }
    const uint8_t * ConstBytes() const { return mBytes; }
    uint8_t * Bytes() { return mBytes; }
    CHIP_ERROR SetBytes(const uint8_t * data, size_t len);

private:
    uint8_t mBytes[kDilithium_PublicKey_Length];
};

class DilithiumKeypair
{
public:
    DilithiumKeypair() = default;
    ~DilithiumKeypair() { Clear(); }

    CHIP_ERROR Initialize();
    // Deterministic keygen; persist only the 32-byte seed for long-lived (NOC/RCAC) keys.
    CHIP_ERROR InitializeFromSeed(const uint8_t * seed, size_t seed_len);
    CHIP_ERROR Sign(const uint8_t * msg, size_t msg_len, DilithiumSignature & out_sig) const;
    CHIP_ERROR Verify(const DilithiumPublicKey & pub, const uint8_t * msg, size_t msg_len,
                      const DilithiumSignature & sig) const;
    // Span-based verify for callers holding the key/sig inside a cert buffer (no 1.3 KB copies).
    static CHIP_ERROR VerifyRaw(const uint8_t * pub, size_t pub_len, const uint8_t * msg, size_t msg_len, const uint8_t * sig,
                                size_t sig_len);
    CHIP_ERROR Pubkey(DilithiumPublicKey & out_pub) const;
    void Clear();

private:
    uint8_t mPrivate[kDilithium_PrivateKey_Length];
    uint8_t mPublic[kDilithium_PublicKey_Length];
};

} // namespace Crypto
} // namespace chip
