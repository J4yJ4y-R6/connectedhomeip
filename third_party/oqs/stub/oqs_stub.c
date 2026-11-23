/* Real liboqs API implementation using the reference Kyber and Dilithium
 * implementations. Both are pure portable C (no BoringSSL dependency).
 * The level is selected at build time (see oqs.h: CHIP_PQC_KYBER_K, CHIP_PQC_DILITHIUM_MODE).
 *
 * Kyber:     kyber-reference/ref/  (pqcrystals_kyber{512,768,1024}_ref_*)
 * Dilithium: dilithium-reference/ref/ (pqcrystals_dilithium{2,3,5}_ref_*)
 */

#include "../include/oqs/oqs.h"
#include <stdlib.h>
#include <string.h>

#define PQC_CAT4_(a, b, c, d) a##b##c##d
#define PQC_CAT4(a, b, c, d) PQC_CAT4_(a, b, c, d)
#define KYBER_FN(f) PQC_CAT4(pqcrystals_kyber, OQS_KYBER_LEVEL, _ref_, f)
#define DILITHIUM_FN(f) PQC_CAT4(pqcrystals_dilithium, CHIP_PQC_DILITHIUM_MODE, _ref_, f)

/* ===== Kyber reference implementation ===== */
int KYBER_FN(keypair)(uint8_t *pk, uint8_t *sk);
int KYBER_FN(enc)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int KYBER_FN(dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

OQS_KEM *OQS_KEM_new(const char *method_name)
{
    OQS_KEM *kem = (OQS_KEM *)malloc(sizeof(OQS_KEM));
    if (!kem) return NULL;

    if (method_name && strcmp(method_name, OQS_KEM_alg_kyber) == 0) {
        kem->length_public_key  = OQS_KYBER_PK_BYTES;
        kem->length_secret_key  = OQS_KYBER_SK_BYTES;
        kem->length_ciphertext  = OQS_KYBER_CT_BYTES;
        kem->length_shared_secret = 32;
    } else {
        free(kem);
        return NULL;
    }
    kem->method_name = method_name;
    return kem;
}

void OQS_KEM_free(OQS_KEM *kem) { free(kem); }

int OQS_KEM_keypair(const OQS_KEM *kem, uint8_t *public_key, uint8_t *secret_key)
{
    if (!kem || kem->length_public_key != OQS_KYBER_PK_BYTES || kem->length_secret_key != OQS_KYBER_SK_BYTES)
        return -1;
    return KYBER_FN(keypair)(public_key, secret_key);
}

int OQS_KEM_encaps(const OQS_KEM *kem, uint8_t *ciphertext, uint8_t *shared_secret,
                   const uint8_t *public_key)
{
    if (!kem || kem->length_ciphertext != OQS_KYBER_CT_BYTES || kem->length_shared_secret != 32)
        return -1;
    return KYBER_FN(enc)(ciphertext, shared_secret, public_key);
}

int OQS_KEM_decaps(const OQS_KEM *kem, uint8_t *shared_secret, const uint8_t *ciphertext,
                   const uint8_t *secret_key)
{
    if (!kem || kem->length_ciphertext != OQS_KYBER_CT_BYTES || kem->length_shared_secret != 32)
        return -1;
    return KYBER_FN(dec)(shared_secret, ciphertext, secret_key);
}

/* ===== Dilithium reference implementation ===== */
/* Compiled with -DDILITHIUM_MODE=<mode>; functions are namespaced as
 * pqcrystals_dilithium<mode>_ref_* via the DILITHIUM_NAMESPACE macro in config.h. */
int DILITHIUM_FN(keypair)(uint8_t *pk, uint8_t *sk);
int DILITHIUM_FN(signature)(uint8_t *sig, size_t *siglen,
                            const uint8_t *m, size_t mlen,
                            const uint8_t *ctx, size_t ctxlen,
                            const uint8_t *sk);
int DILITHIUM_FN(verify)(const uint8_t *sig, size_t siglen,
                         const uint8_t *m, size_t mlen,
                         const uint8_t *ctx, size_t ctxlen,
                         const uint8_t *pk);

#define DILITHIUM_PUBLIC_KEY_BYTES  OQS_DILITHIUM_PK_BYTES
#define DILITHIUM_PRIVATE_KEY_BYTES OQS_DILITHIUM_SK_BYTES
#define DILITHIUM_SIGNATURE_BYTES   OQS_DILITHIUM_SIG_BYTES

OQS_SIG *OQS_SIG_new(const char *method_name)
{
    OQS_SIG *sig = (OQS_SIG *)malloc(sizeof(OQS_SIG));
    if (!sig) return NULL;

    if (method_name && strcmp(method_name, OQS_SIG_alg_dilithium) == 0) {
        sig->length_public_key    = DILITHIUM_PUBLIC_KEY_BYTES;
        sig->length_secret_key    = DILITHIUM_PRIVATE_KEY_BYTES;
        sig->length_signature     = DILITHIUM_SIGNATURE_BYTES;
        sig->length_signature_max = DILITHIUM_SIGNATURE_BYTES;
    } else {
        free(sig);
        return NULL;
    }
    sig->method_name = method_name;
    return sig;
}

void OQS_SIG_free(OQS_SIG *sig) { free(sig); }

int OQS_SIG_keypair(const OQS_SIG *sig, uint8_t *public_key, uint8_t *secret_key)
{
    if (!sig || sig->length_public_key != DILITHIUM_PUBLIC_KEY_BYTES ||
        sig->length_secret_key != DILITHIUM_PRIVATE_KEY_BYTES)
        return -1;
    return DILITHIUM_FN(keypair)(public_key, secret_key);
}

int OQS_SIG_sign(const OQS_SIG *sig, uint8_t *signature, size_t *signature_len,
                 const uint8_t *message, size_t message_len, const uint8_t *secret_key)
{
    if (!sig || sig->length_signature != DILITHIUM_SIGNATURE_BYTES)
        return -1;
    /* ctx=NULL, ctxlen=0: empty context, safe per reference implementation */
    return DILITHIUM_FN(signature)(signature, signature_len,
                                               message, message_len,
                                               NULL, 0, secret_key);
}

int OQS_SIG_verify(const OQS_SIG *sig, const uint8_t *message, size_t message_len,
                   const uint8_t *signature, size_t signature_len, const uint8_t *public_key)
{
    if (!sig || sig->length_signature != DILITHIUM_SIGNATURE_BYTES ||
        signature_len != DILITHIUM_SIGNATURE_BYTES)
        return -1;
    return DILITHIUM_FN(verify)(signature, signature_len,
                                            message, message_len,
                                            NULL, 0, public_key);
}
