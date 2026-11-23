/*
 * Minimal PQC stubs implementation.
 * Real implementations should call into a PQC library (liboqs, vendor lib, or bundled source).
 */

#include "CHIPCryptoPALPQC.h"
#include "CHIPCryptoPAL.h"
#include <lib/support/logging/CHIPLogging.h>

#ifdef ESP_PLATFORM
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#endif
#include <algorithm>
#include <cstring>
#include <cstdlib>

#if defined(__has_include)
#if __has_include(<oqs/oqs.h>)
#define HAVE_OQS 1
#include <oqs/oqs.h>
static_assert(chip::Crypto::kKyber_PublicKey_Length == OQS_KYBER_PK_BYTES && chip::Crypto::kKyber_PrivateKey_Length == OQS_KYBER_SK_BYTES &&
                  chip::Crypto::kKyber_Ciphertext_Length == OQS_KYBER_CT_BYTES,
              "Kyber sizes in CHIPCryptoPALPQC.h disagree with oqs.h");
static_assert(chip::Crypto::kDilithium_PublicKey_Length == OQS_DILITHIUM_PK_BYTES &&
                  chip::Crypto::kDilithium_PrivateKey_Length == OQS_DILITHIUM_SK_BYTES &&
                  chip::Crypto::kDilithium_Signature_Length == OQS_DILITHIUM_SIG_BYTES,
              "Dilithium sizes in CHIPCryptoPALPQC.h disagree with oqs.h");
#else
#define HAVE_OQS 0
#endif
#else
#define HAVE_OQS 0
#endif

namespace chip {
namespace Crypto {

// ---------------------------------------------------------------------------
// Deep-stack offload
//
// The Dilithium-3 reference implementation keeps its polynomial matrices in
// automatic storage: sign() alone needs ~78 KB of stack (mat[K] is a 6-element
// polyvecl = 30 KB by itself), and keypair()/verify() need ~60 KB. That is an
// order of magnitude more than the CHIP task's stack, so on FreeRTOS targets we
// run those three operations on a short-lived task with a stack sized for them
// and block the caller until it finishes. On hosted platforms the thread stack
// is already large enough and the call runs inline.
// ---------------------------------------------------------------------------

#ifndef CHIP_PQC_DILITHIUM_STACK_SIZE
#if CHIP_PQC_DILITHIUM_MODE == 5
#define CHIP_PQC_DILITHIUM_STACK_SIZE (144 * 1024) // 8x7 matrix; mode 3 measured ~78 KB. Not yet measured for mode 5.
#else
#define CHIP_PQC_DILITHIUM_STACK_SIZE (96 * 1024)
#endif
#endif

#ifdef ESP_PLATFORM

namespace {

struct DeepStackJob
{
    CHIP_ERROR (*fn)(void * ctx);
    void * ctx;
    CHIP_ERROR result;
    SemaphoreHandle_t done;
};

void DeepStackTrampoline(void * param)
{
    DeepStackJob * job = static_cast<DeepStackJob *>(param);
    job->result        = job->fn(job->ctx);

    // ESP-IDF reports the high-water mark in bytes; log it so the real headroom
    // of CHIP_PQC_DILITHIUM_STACK_SIZE is measurable rather than guessed.
    ChipLogProgress(Crypto, "[PQC] Dilithium deep-stack task: %u of %u stack bytes still free",
                    static_cast<unsigned>(uxTaskGetStackHighWaterMark(nullptr)),
                    static_cast<unsigned>(CHIP_PQC_DILITHIUM_STACK_SIZE));

    xSemaphoreGive(job->done);
    vTaskDelete(nullptr);
}

} // namespace

static CHIP_ERROR RunOnDeepStack(CHIP_ERROR (*fn)(void * ctx), void * ctx)
{
    DeepStackJob job = { fn, ctx, CHIP_ERROR_INTERNAL, nullptr };

    job.done = xSemaphoreCreateBinary();
    if (job.done == nullptr)
    {
        ChipLogError(Crypto, "[PQC] Dilithium deep-stack: semaphore allocation failed");
        return CHIP_ERROR_NO_MEMORY;
    }

    // Same priority as the caller, so the handshake neither starves nor preempts.
    TaskHandle_t task = nullptr;
    BaseType_t rc     = xTaskCreate(DeepStackTrampoline, "pqc_dilithium", CHIP_PQC_DILITHIUM_STACK_SIZE, &job,
                                    uxTaskPriorityGet(nullptr), &task);
    if (rc != pdPASS)
    {
        vSemaphoreDelete(job.done);
        ChipLogError(Crypto, "[PQC] Dilithium deep-stack: cannot create task with %u-byte stack (free heap %u bytes)",
                     static_cast<unsigned>(CHIP_PQC_DILITHIUM_STACK_SIZE),
                     static_cast<unsigned>(esp_get_free_heap_size()));
        return CHIP_ERROR_NO_MEMORY;
    }

    xSemaphoreTake(job.done, portMAX_DELAY);
    vSemaphoreDelete(job.done);
    return job.result;
}

#else // !ESP_PLATFORM

static CHIP_ERROR RunOnDeepStack(CHIP_ERROR (*fn)(void * ctx), void * ctx)
{
    return fn(ctx);
}

#endif // ESP_PLATFORM

CHIP_ERROR KyberKeypair::Initialize()
{
#if HAVE_OQS
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Initialize() - generating keypair");
    
    // Generate Kyber KEM keypair using liboqs
    OQS_KEM * kem = OQS_KEM_new(OQS_KEM_alg_kyber);
    if (kem == nullptr)
    {
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Initialize() - OQS_KEM_new failed");
        return CHIP_ERROR_INTERNAL;
    }

    uint8_t *pub = reinterpret_cast<uint8_t *>(malloc(kem->length_public_key));
    uint8_t *priv = reinterpret_cast<uint8_t *>(malloc(kem->length_secret_key));
    if (!pub || !priv)
    {
        OQS_KEM_free(kem);
        free(pub);
        free(priv);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Initialize() - malloc failed");
        return CHIP_ERROR_NO_MEMORY;
    }

    if (OQS_KEM_keypair(kem, pub, priv) != OQS_SUCCESS)
    {
        free(pub);
        free(priv);
        OQS_KEM_free(kem);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Initialize() - keypair generation failed");
        return CHIP_ERROR_INTERNAL;
    }

    // Store keys (truncate/copy into internal buffers)
    size_t copy_pub = std::min<size_t>(kem->length_public_key, sizeof(mPublic));
    size_t copy_priv = std::min<size_t>(kem->length_secret_key, sizeof(mPrivate));
    memcpy(mPublic, pub, copy_pub);
    memcpy(mPrivate, priv, copy_priv);

    free(pub);
    free(priv);
    OQS_KEM_free(kem);
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Initialize() - SUCCESS (pk=%zu, sk=%zu)", copy_pub, copy_priv);
    return CHIP_NO_ERROR;
#else
    (void)mPublic;
    (void)mPrivate;
    ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Initialize() - HAVE_OQS not defined");
    return CHIP_ERROR_UNSUPPORTED_CHIP_FEATURE;
#endif
}

CHIP_ERROR KyberKeypair::Encapsulate(const KyberPublicKey & pub, uint8_t * ciphertext, size_t ciphertext_len,
                                     KyberSharedSecret & out_secret) const
{
#if HAVE_OQS
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Encapsulate() - ct_len=%zu", ciphertext_len);
    
    // Use Kyber-768 KEM
    OQS_KEM * kem = OQS_KEM_new(OQS_KEM_alg_kyber);
    if (kem == nullptr)
    {
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Encapsulate() - OQS_KEM_new failed");
        return CHIP_ERROR_INTERNAL;
    }

    if (ciphertext_len < static_cast<size_t>(kem->length_ciphertext))
    {
        OQS_KEM_free(kem);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Encapsulate() - buffer too small (need %d, have %zu)",
                     kem->length_ciphertext, ciphertext_len);
        return CHIP_ERROR_BUFFER_TOO_SMALL;
    }

    uint8_t *shared = reinterpret_cast<uint8_t *>(malloc(kem->length_shared_secret));
    if (!shared)
    {
        OQS_KEM_free(kem);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Encapsulate() - malloc failed");
        return CHIP_ERROR_NO_MEMORY;
    }

    if (OQS_KEM_encaps(kem, ciphertext, shared, pub.ConstBytes()) != OQS_SUCCESS)
    {
        free(shared);
        OQS_KEM_free(kem);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Encapsulate() - encapsulation failed");
        return CHIP_ERROR_INTERNAL;
    }

    // copy shared secret into out_secret
    size_t copy_len = std::min<size_t>(kem->length_shared_secret, out_secret.Capacity());
    CHIP_ERROR setLenErr = out_secret.SetLength(copy_len);
    if (setLenErr != CHIP_NO_ERROR)
    {
        free(shared);
        OQS_KEM_free(kem);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Encapsulate() - SetLength failed");
        return setLenErr;
    }
    memcpy(out_secret.Bytes(), shared, copy_len);

    free(shared);
    OQS_KEM_free(kem);
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Encapsulate() - SUCCESS (shared_secret=%zu)", copy_len);
    return CHIP_NO_ERROR;
#else
    (void)pub;
    (void)ciphertext;
    (void)ciphertext_len;
    (void)out_secret;
    ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Encapsulate() - HAVE_OQS not defined");
    return CHIP_ERROR_UNSUPPORTED_CHIP_FEATURE;
#endif
}

CHIP_ERROR KyberKeypair::Decapsulate(const uint8_t * ciphertext, size_t ciphertext_len, KyberSharedSecret & out_secret) const
{
#if HAVE_OQS
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Decapsulate() - ct_len=%zu", ciphertext_len);
    
    OQS_KEM * kem = OQS_KEM_new(OQS_KEM_alg_kyber);
    if (kem == nullptr)
    {
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Decapsulate() - OQS_KEM_new failed");
        return CHIP_ERROR_INTERNAL;
    }

    uint8_t *shared = reinterpret_cast<uint8_t *>(malloc(kem->length_shared_secret));
    if (!shared)
    {
        OQS_KEM_free(kem);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Decapsulate() - malloc failed");
        return CHIP_ERROR_NO_MEMORY;
    }

    if (OQS_KEM_decaps(kem, shared, ciphertext, mPrivate) != OQS_SUCCESS)
    {
        free(shared);
        OQS_KEM_free(kem);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Decapsulate() - decapsulation failed");
        return CHIP_ERROR_INTERNAL;
    }

    size_t copy_len = std::min<size_t>(kem->length_shared_secret, out_secret.Capacity());
    CHIP_ERROR setLenErr = out_secret.SetLength(copy_len);
    if (setLenErr != CHIP_NO_ERROR)
    {
        free(shared);
        OQS_KEM_free(kem);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Decapsulate() - SetLength failed");
        return setLenErr;
    }
    memcpy(out_secret.Bytes(), shared, copy_len);

    free(shared);
    OQS_KEM_free(kem);
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Decapsulate() - SUCCESS (shared_secret=%zu)", copy_len);
    return CHIP_NO_ERROR;
#else
    (void)ciphertext;
    (void)ciphertext_len;
    (void)out_secret;
    ChipLogError(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Decapsulate() - HAVE_OQS not defined");
    return CHIP_ERROR_UNSUPPORTED_CHIP_FEATURE;
#endif
}

CHIP_ERROR KyberPublicKey::SetBytes(const uint8_t * data, size_t len)
{
#if HAVE_OQS
    VerifyOrReturnError(data != nullptr, CHIP_ERROR_INVALID_ARGUMENT);
    VerifyOrReturnError(len == kKyber_PublicKey_Length, CHIP_ERROR_INVALID_ARGUMENT);

    memcpy(mBytes, data, len);
    ChipLogProgress(Crypto, "[PQC] KyberPublicKey::SetBytes() - SUCCESS");
    return CHIP_NO_ERROR;
#else
    (void)data;
    (void)len;
    return CHIP_ERROR_UNSUPPORTED_CHIP_FEATURE;
#endif
}

CHIP_ERROR KyberKeypair::Pubkey(KyberPublicKey & out_pub) const
{
    return out_pub.SetBytes(mPublic, sizeof(mPublic));
}

void KyberKeypair::Clear()
{
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_KYBER_NAME " Clear() - wiping sensitive keys");
    ClearSecretData(mPrivate);
    ClearSecretData(mPublic);
}

namespace {
struct DilithiumInitArgs
{
    uint8_t * pub;
    size_t pub_cap;
    uint8_t * priv;
    size_t priv_cap;
};
} // namespace

static CHIP_ERROR DilithiumInitializeOnStack(void * ctx)
{
    DilithiumInitArgs & a = *static_cast<DilithiumInitArgs *>(ctx);
    uint8_t * mPublic     = a.pub;
    uint8_t * mPrivate    = a.priv;
#if HAVE_OQS
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Initialize() - generating keypair");
    
    OQS_SIG * sig = OQS_SIG_new(OQS_SIG_alg_dilithium);
    if (sig == nullptr)
    {
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Initialize() - OQS_SIG_new failed");
        return CHIP_ERROR_INTERNAL;
    }

    uint8_t *pub = reinterpret_cast<uint8_t *>(malloc(sig->length_public_key));
    uint8_t *priv = reinterpret_cast<uint8_t *>(malloc(sig->length_secret_key));
    if (!pub || !priv)
    {
        OQS_SIG_free(sig);
        free(pub);
        free(priv);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Initialize() - malloc failed");
        return CHIP_ERROR_NO_MEMORY;
    }

    if (OQS_SIG_keypair(sig, pub, priv) != OQS_SUCCESS)
    {
        free(pub);
        free(priv);
        OQS_SIG_free(sig);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Initialize() - keypair generation failed");
        return CHIP_ERROR_INTERNAL;
    }

    size_t copy_pub = std::min<size_t>(sig->length_public_key, a.pub_cap);
    size_t copy_priv = std::min<size_t>(sig->length_secret_key, a.priv_cap);
    memcpy(mPublic, pub, copy_pub);
    memcpy(mPrivate, priv, copy_priv);

    free(pub);
    free(priv);
    OQS_SIG_free(sig);
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Initialize() - SUCCESS (pk=%zu, sk=%zu)", copy_pub, copy_priv);
    return CHIP_NO_ERROR;
#else
    (void)mPublic;
    (void)mPrivate;
    ChipLogError(Crypto, "PQC: Dilithium-3 Initialize() - HAVE_OQS not defined");
    return CHIP_ERROR_UNSUPPORTED_CHIP_FEATURE;
#endif
}

CHIP_ERROR DilithiumKeypair::Initialize()
{
    DilithiumInitArgs args = { mPublic, sizeof(mPublic), mPrivate, sizeof(mPrivate) };
    return RunOnDeepStack(DilithiumInitializeOnStack, &args);
}

CHIP_ERROR DilithiumPublicKey::SetBytes(const uint8_t * data, size_t len)
{
    ChipLogProgress(Crypto, "[PQC] DilithiumPublicKey::SetBytes() - len=%zu (expected %zu)", len, kDilithium_PublicKey_Length);
    
    VerifyOrReturnError(data != nullptr, CHIP_ERROR_INVALID_ARGUMENT);
    VerifyOrReturnError(len == kDilithium_PublicKey_Length, CHIP_ERROR_INVALID_ARGUMENT);

    memcpy(mBytes, data, len);
    ChipLogProgress(Crypto, "[PQC] DilithiumPublicKey::SetBytes() - SUCCESS");
    return CHIP_NO_ERROR;
}

namespace {
struct DilithiumSignArgs
{
    const uint8_t * priv;
    const uint8_t * msg;
    size_t msg_len;
    DilithiumSignature * out_sig;
};
} // namespace

static CHIP_ERROR DilithiumSignOnStack(void * ctx)
{
    DilithiumSignArgs & a         = *static_cast<DilithiumSignArgs *>(ctx);
    const uint8_t * mPrivate      = a.priv;
    const uint8_t * msg           = a.msg;
    const size_t msg_len          = a.msg_len;
    DilithiumSignature & out_sig  = *a.out_sig;
#if HAVE_OQS
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Sign() - signing %zu-byte message", msg_len);
    
    OQS_SIG * sig = OQS_SIG_new(OQS_SIG_alg_dilithium);
    if (sig == nullptr)
    {
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Sign() - OQS_SIG_new failed");
        return CHIP_ERROR_INTERNAL;
    }

    size_t sig_len = sig->length_signature;
    uint8_t *signed_msg = reinterpret_cast<uint8_t *>(malloc(sig_len));
    if (!signed_msg)
    {
        OQS_SIG_free(sig);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Sign() - malloc failed");
        return CHIP_ERROR_NO_MEMORY;
    }

    if (OQS_SIG_sign(sig, signed_msg, &sig_len, msg, msg_len, mPrivate) != OQS_SUCCESS)
    {
        free(signed_msg);
        OQS_SIG_free(sig);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Sign() - signing failed");
        return CHIP_ERROR_INTERNAL;
    }

    size_t copy_len = std::min<size_t>(sig_len, out_sig.Capacity());
    CHIP_ERROR setLenErr = out_sig.SetLength(copy_len);
    if (setLenErr != CHIP_NO_ERROR)
    {
        free(signed_msg);
        OQS_SIG_free(sig);
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Sign() - SetLength failed");
        return setLenErr;
    }
    memcpy(out_sig.Bytes(), signed_msg, copy_len);

    free(signed_msg);
    OQS_SIG_free(sig);
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Sign() - SUCCESS (signature=%zu bytes)", copy_len);
    return CHIP_NO_ERROR;
#else
    (void)msg;
    (void)msg_len;
    (void)out_sig;
    return CHIP_ERROR_UNSUPPORTED_CHIP_FEATURE;
#endif
}

CHIP_ERROR DilithiumKeypair::Sign(const uint8_t * msg, size_t msg_len, DilithiumSignature & out_sig) const
{
    DilithiumSignArgs args = { mPrivate, msg, msg_len, &out_sig };
    return RunOnDeepStack(DilithiumSignOnStack, &args);
}

namespace {
struct DilithiumVerifyArgs
{
    const DilithiumPublicKey * pub;
    const uint8_t * msg;
    size_t msg_len;
    const DilithiumSignature * sig;
};
} // namespace

static CHIP_ERROR DilithiumVerifyOnStack(void * ctx)
{
    DilithiumVerifyArgs & a       = *static_cast<DilithiumVerifyArgs *>(ctx);
    const DilithiumPublicKey & pub = *a.pub;
    const uint8_t * msg            = a.msg;
    const size_t msg_len           = a.msg_len;
    const DilithiumSignature & sig = *a.sig;
#if HAVE_OQS
    ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Verify() - verifying %zu-byte message with %zu-byte signature", msg_len, sig.Length());
    
    OQS_SIG * verifier = OQS_SIG_new(OQS_SIG_alg_dilithium);
    if (verifier == nullptr)
    {
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Verify() - OQS_SIG_new failed");
        return CHIP_ERROR_INTERNAL;
    }

    int rc = OQS_SIG_verify(verifier, msg, msg_len, sig.ConstBytes(), sig.Length(), pub.ConstBytes());
    OQS_SIG_free(verifier);
    
    if (rc == OQS_SUCCESS)
    {
        ChipLogProgress(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Verify() - SUCCESS (signature valid)");
        return CHIP_NO_ERROR;
    }
    else
    {
        ChipLogError(Crypto, "[PQC] " CHIP_PQC_DILITHIUM_NAME " Verify() - FAILED (signature invalid)");
        return CHIP_ERROR_INVALID_SIGNATURE;
    }
#else
    (void)pub;
    (void)msg;
    (void)msg_len;
    (void)sig;
    return CHIP_ERROR_UNSUPPORTED_CHIP_FEATURE;
#endif
}

CHIP_ERROR DilithiumKeypair::Verify(const DilithiumPublicKey & pub, const uint8_t * msg, size_t msg_len,
                                    const DilithiumSignature & sig) const
{
    DilithiumVerifyArgs args = { &pub, msg, msg_len, &sig };
    return RunOnDeepStack(DilithiumVerifyOnStack, &args);
}

CHIP_ERROR DilithiumKeypair::Pubkey(DilithiumPublicKey & out_pub) const
{
    return out_pub.SetBytes(mPublic, sizeof(mPublic));
}

void DilithiumKeypair::Clear()
{
    ClearSecretData(mPrivate);
    ClearSecretData(mPublic);
}

} // namespace Crypto
} // namespace chip
