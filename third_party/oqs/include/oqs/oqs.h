/* Minimal stub header for liboqs to allow builds without the real library.
 * Replace with upstream <oqs/oqs.h> when vendoring real liboqs.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OQS_SUCCESS 0

typedef struct {
    int length_public_key;
    int length_secret_key;
    int length_ciphertext;
    int length_shared_secret;
    const char *method_name;
} OQS_KEM;

typedef struct {
    int length_public_key;
    int length_secret_key;
    int length_signature;
    int length_signature_max;
    const char *method_name;
} OQS_SIG;

/* Security level, selected at build time (GN: chip_pqc_kyber_k / chip_pqc_dilithium_mode).
 * Kyber K: 2 = ML-KEM-512, 3 = ML-KEM-768, 4 = ML-KEM-1024. Dilithium mode: 2/3/5 = ML-DSA-44/65/87. */
#ifndef CHIP_PQC_KYBER_K
#define CHIP_PQC_KYBER_K 2
#endif
#ifndef CHIP_PQC_DILITHIUM_MODE
#define CHIP_PQC_DILITHIUM_MODE 2
#endif

#if CHIP_PQC_KYBER_K == 2
#define OQS_KYBER_LEVEL 512
#define OQS_KYBER_PK_BYTES 800
#define OQS_KYBER_SK_BYTES 1632
#define OQS_KYBER_CT_BYTES 768
#elif CHIP_PQC_KYBER_K == 3
#define OQS_KYBER_LEVEL 768
#define OQS_KYBER_PK_BYTES 1184
#define OQS_KYBER_SK_BYTES 2400
#define OQS_KYBER_CT_BYTES 1088
#elif CHIP_PQC_KYBER_K == 4
#define OQS_KYBER_LEVEL 1024
#define OQS_KYBER_PK_BYTES 1568
#define OQS_KYBER_SK_BYTES 3168
#define OQS_KYBER_CT_BYTES 1568
#else
#error "CHIP_PQC_KYBER_K must be 2, 3 or 4"
#endif

#if CHIP_PQC_DILITHIUM_MODE == 2
#define OQS_MLDSA_LEVEL 44
#define OQS_DILITHIUM_PK_BYTES 1312
#define OQS_DILITHIUM_SK_BYTES 2560
#define OQS_DILITHIUM_SIG_BYTES 2420
#elif CHIP_PQC_DILITHIUM_MODE == 3
#define OQS_MLDSA_LEVEL 65
#define OQS_DILITHIUM_PK_BYTES 1952
#define OQS_DILITHIUM_SK_BYTES 4032
#define OQS_DILITHIUM_SIG_BYTES 3309
#elif CHIP_PQC_DILITHIUM_MODE == 5
#define OQS_MLDSA_LEVEL 87
#define OQS_DILITHIUM_PK_BYTES 2592
#define OQS_DILITHIUM_SK_BYTES 4896
#define OQS_DILITHIUM_SIG_BYTES 4627
#else
#error "CHIP_PQC_DILITHIUM_MODE must be 2, 3 or 5"
#endif

#define OQS_PQC_STR_(x) #x
#define OQS_PQC_STR(x) OQS_PQC_STR_(x)

/* Algorithm identifiers for the selected level */
#define OQS_KEM_alg_kyber "KYBER_KEM_" OQS_PQC_STR(OQS_KYBER_LEVEL)
#define OQS_SIG_alg_dilithium "DILITHIUM_SIG_" OQS_PQC_STR(CHIP_PQC_DILITHIUM_MODE)

/* KEM API (minimal subset) */
OQS_KEM *OQS_KEM_new(const char *method_name);
void OQS_KEM_free(OQS_KEM *kem);
int OQS_KEM_keypair(const OQS_KEM *kem, uint8_t *public_key, uint8_t *secret_key);
int OQS_KEM_encaps(const OQS_KEM *kem, uint8_t *ciphertext, uint8_t *shared_secret, const uint8_t *public_key);
int OQS_KEM_decaps(const OQS_KEM *kem, uint8_t *shared_secret, const uint8_t *ciphertext, const uint8_t *secret_key);

/* Signature API (minimal subset) */
OQS_SIG *OQS_SIG_new(const char *method_name);
void OQS_SIG_free(OQS_SIG *sig);
int OQS_SIG_keypair(const OQS_SIG *sig, uint8_t *public_key, uint8_t *secret_key);
int OQS_SIG_keypair_from_seed(const OQS_SIG *sig, uint8_t *public_key, uint8_t *secret_key, const uint8_t *seed);
int OQS_SIG_sign(const OQS_SIG *sig, uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
                 const uint8_t *secret_key);
int OQS_SIG_verify(const OQS_SIG *sig, const uint8_t *message, size_t message_len, const uint8_t *signature, size_t signature_len,
                   const uint8_t *public_key);

#ifdef __cplusplus
}
#endif
