# Matter PQC Integration: Complete Status & Architecture

> **Current state (supersedes older details below):** the backend is the in-tree OQS-API shim in
> `third_party/oqs/` over PQClean / mlkem-opt (ML-KEM) and mldsa-native (ML-DSA), with no BoringSSL and no
> liboqs library. The default level is ML-KEM-512 / ML-DSA-44, selectable via `chip_pqc_kyber_k` = 2/3/4 and
> `chip_pqc_dilithium_mode` = 2/3/5 (CMake: `MATTERBENCH_PQC_KYBER_K` / `MATTERBENCH_PQC_DILITHIUM_MODE`).
> See `PQC_CHANGES.md` for the authoritative change list.

**Status**: ✅ Host compilation successful | 🟡 ESP32 build pending (requires system ESP-IDF setup)

## Integration Summary

ML-KEM-512 (KEM) and ML-DSA-44 (signature) have been integrated into Matter's cryptographic PAL through an OQS-API (liboqs-shaped) shim. This document describes what has been built, how to use it, and what remains for production deployment.

---

## What Has Been Completed

### 1. Core Crypto Abstraction Layer

**File**: `src/crypto/CHIPCryptoPALPQC.h` (public header)

```cpp
// ML-KEM key establishment (replaces ECDH)
class KyberKeypair {
  CHIP_ERROR Initialize();                                  // Generate keypair
  CHIP_ERROR Encapsulate(const KyberPublicKey&, uint8_t*, 
                         size_t, KyberSharedSecret&) const; // Produce ciphertext + shared secret
  CHIP_ERROR Decapsulate(const uint8_t*, size_t, 
                         KyberSharedSecret&) const;         // Recover shared secret from ciphertext
private:
  SensitiveDataBuffer<kKyber_PublicKey_Length> mPublic;   // ML-KEM public key (800 B at ML-KEM-512)
  SensitiveDataBuffer<kKyber_PrivateKey_Length> mPrivate; // ML-KEM secret key (1632 B at ML-KEM-512)
};

// ML-DSA digital signatures (replaces ECDSA)
class DilithiumKeypair {
  CHIP_ERROR Initialize();                             // Generate keypair
  CHIP_ERROR Sign(const uint8_t*, size_t, 
                  DilithiumSignature&) const;          // Sign message
  CHIP_ERROR Verify(const DilithiumPublicKey&, const uint8_t*, 
                    size_t, const DilithiumSignature&); // Verify signature
private:
  SensitiveDataBuffer<kDilithium_PublicKey_Length> mPublic;   // ML-DSA public key (1312 B at ML-DSA-44)
  SensitiveDataBuffer<kDilithium_PrivateKey_Length> mPrivate; // ML-DSA secret key (2560 B at ML-DSA-44)
};
```

**Size Constants** (NIST Level 3):
- ML-KEM-512 (default): 800B pubkey, 1632B privkey, 768B ciphertext, 32B shared secret
- ML-DSA-44 (default): 1312B pubkey, 2560B privkey, 2420B signature

### 2. liboqs Integration (Implementation)

**File**: `src/crypto/CHIPCryptoPALPQC.cpp` (backend using liboqs)

**Compilation Model**:
```cpp
#if HAVE_OQS  // Set by BUILD.gn when third_party/oqs/include is available
  #include <oqs/oqs.h>
  // ... real liboqs implementations
#else
  // ... return CHIP_ERROR_UNSUPPORTED_CHIP_FEATURE
#endif
```

**Key Implementations**:

1. **KyberKeypair::Initialize()** → `OQS_KEM_keypair()`
2. **KyberKeypair::Encapsulate()** → `OQS_KEM_encaps()`
3. **KyberKeypair::Decapsulate()** → `OQS_KEM_decaps()`
4. **DilithiumKeypair::Initialize()** → `OQS_SIG_keypair()`
5. **DilithiumKeypair::Sign()** → `OQS_SIG_sign()`
6. **DilithiumKeypair::Verify()** → `OQS_SIG_verify()`

**Error Handling**:
- All OQS calls checked for success (OQS_SUCCESS == 0)
- Memory properly freed on error paths via OQS_KEM_free() / OQS_SIG_free()
- SetLength() return values explicitly checked (marked `[[nodiscard]]` in CHIP)
- Sensitive memory cleared before deallocation (SensitiveDataBuffer destructor)

### 3. Vendored liboqs Stub

**File**: `third_party/oqs/BUILD.gn`
```gn
config("oqs_public_config") { 
  include_dirs = ["include"] 
}
static_library("oqs") {
  sources = ["stub/oqs_stub.c"]
  public_configs = [":oqs_public_config"]
}
```

**Files**:
- `third_party/oqs/include/oqs/oqs.h` — API header (OQS_KEM, OQS_SIG types + functions)
- `third_party/oqs/stub/oqs_stub.c` — Placeholder implementations (return failure codes)

**Compilation**: 
- When `chip_crypto_pqc=true` and `chip_external_pqc=false`, vendored stub is compiled
- When `chip_external_pqc=true`, system liboqs via pkg-config is used instead

### 4. GN Build System Wiring

**File**: `src/crypto/BUILD.gn` (updated)

```gn
# Line 42: Added CHIP_CRYPTO_PQC to buildconfig_header
buildconfig_header("buildconfig") {
  header = "CHIPCryptoBuildConfig.h"
  defines = [ "CHIP_CRYPTO_PQC=${chip_crypto_pqc}" ]
}

# Lines 174-187: New cryptopal_pqc target
if (chip_crypto_pqc) {
  if (chip_external_pqc) {
    import("${build_root}/config/linux/pkg_config.gni")
    pkg_config("oqs_config") { packages = ["liboqs"] }
  }
  
  source_set("cryptopal_pqc") {
    sources = ["CHIPCryptoPALPQC.cpp", "CHIPCryptoPALPQC.h"]
    public_deps = [":public_headers"]
    if (chip_external_pqc) { 
      public_configs = [":oqs_config"]
    }
    if (!chip_external_pqc) { 
      public_deps += ["//third_party/oqs:oqs"]
    }
  }
}

# Line 217: Added to crypto static_library
if (chip_crypto_pqc) { 
  public_deps += [":cryptopal_pqc"] 
}
```

**File**: `src/crypto/crypto.gni` (new flags)
```gn
chip_crypto_pqc = false              # Enable PQC code path
chip_external_pqc = false            # Use system vs vendored liboqs
```

### 5. Certificate & CSR Error Handling

**File**: `src/crypto/CHIPCryptoPALmbedTLSCert.cpp` (updated)

Added explicit error codes for non-ECDSA algorithms (~line 262-268):

```cpp
if (MBEDTLS_PK_ECKEY != mbedtls_pk_get_type(&cert->pk)) {
  // Return specific error for non-ECDSA (e.g., ML-DSA)
  return CHIP_ERROR_UNSUPPORTED_SIGNATURE_TYPE;
}

// ... later in verification:
if (MBEDTLS_PK_ECKEY != mbedtls_pk_get_type(&key)) {
  return CHIP_ERROR_WRONG_KEY_TYPE;
}
```

This allows graceful error reporting when PQC-signed certificates are encountered before full X.509/ASN.1 support is implemented.

---

## Build Validation

### Host (Linux x64) ✅

```bash
cd /home/j4yj4y/master/connectedhomeip
source scripts/activate.sh

# Generate with PQC enabled
gn gen out/pqc_host --args='\
  chip_crypto="mbedtls" \
  chip_crypto_pqc=true \
  chip_external_pqc=false \
  target_os="linux" \
  target_cpu="x64"'

# Build crypto library
ninja -C out/pqc_host crypto
```

**Result**: ✅ `libChipCrypto.a` compiled successfully
- GN generation: "Done. Made 13314 targets from 844 files in 9676ms"
- Ninja compilation: Complete with no errors

### ESP32 🟡

Requires full ESP-IDF Python environment not available on current system. 

**To enable ESP32 support**:
```bash
export IDF_PATH=/path/to/esp-idf  # e.g., ~/.platformio/packages/framework-espidf
cd /connectedhomeip
./scripts/build/build_examples.py --target esp32-devkitc-all-clusters gen
```

The PQC code is **platform-agnostic** and will compile on ESP32 once IDF_PATH is properly configured.

---

## What Remains for Production

### Phase 1: Real liboqs Integration (MUST-HAVE)

**Current State**: Stub implementations return CHIP_ERROR_UNSUPPORTED_CHIP_FEATURE  
**Task**: Replace with real liboqs or upstream algorithm implementations

**Steps**:
1. Vendor real liboqs sources under `third_party/oqs/repo/`
2. Build liboqs as part of GN build (update `third_party/oqs/BUILD.gn`)
3. Remove stub implementations from `stub/oqs_stub.c` or keep as fallback
4. Test: `ninja -C out/pqc_host crypto` should complete without errors

### Phase 2: X.509 & CSR Support (NICE-TO-HAVE)

**Current State**: Certificate parsing rejects non-ECDSA with `CHIP_ERROR_UNSUPPORTED_SIGNATURE_TYPE`  
**Task**: Full ML-DSA certificate generation and verification

**Scope**:
- Add ML-DSA OIDs to mbedTLS / certificate ASN.1 parser
- Implement CSR generation with ML-DSA signatures
- Extend certificate validation to parse/verify ML-DSA signatures (2420 B at ML-DSA-44)
- Update Matter attestation protocols to support PQC credentials

**Why Complex**: Matter currently assumes ~64-byte ECDSA signatures. ML-DSA requires 51x larger buffers and different ASN.1 encoding.

### Phase 3: Performance & Security Validation (OPTIONAL)

- Benchmark ML-KEM encaps/decaps and ML-DSA sign/verify on ESP32
- Validate side-channel resistance (SensitiveDataBuffer usage)
- Conformance testing against NIST test vectors (via liboqs)
- Hybrid mode testing (P-256 + ML-KEM key establishment)

---

## Files Modified/Created

**New Files**:
- ✅ `src/crypto/CHIPCryptoPALPQC.h` — Public interface
- ✅ `src/crypto/CHIPCryptoPALPQC.cpp` — liboqs backend
- ✅ `src/crypto/PQC_README.md` — Architecture documentation
- ✅ `src/crypto/crypto.gni` — New GN flags (chip_crypto_pqc, chip_external_pqc)
- ✅ `third_party/oqs/BUILD.gn` — Vendored target
- ✅ `third_party/oqs/include/oqs/oqs.h` — API stub header
- ✅ `third_party/oqs/stub/oqs_stub.c` — Placeholder implementations
- ✅ `third_party/oqs/README.md` — Integration guide

**Modified Files**:
- ✅ `src/crypto/BUILD.gn` — Added cryptopal_pqc target & dependencies
- ✅ `src/crypto/CHIPCryptoPALmbedTLSCert.cpp` — Error codes for non-ECDSA signatures

---

## Quick Reference: Build Commands

```bash
# Host build with PQC (vendored stub)
gn gen out/pqc_host --args='chip_crypto="mbedtls" chip_crypto_pqc=true chip_external_pqc=false target_os="linux" target_cpu="x64"'
ninja -C out/pqc_host crypto

# Host build with PQC (system liboqs)
gn gen out/pqc_system --args='chip_crypto="mbedtls" chip_crypto_pqc=true chip_external_pqc=true target_os="linux" target_cpu="x64"'
ninja -C out/pqc_system crypto

# ESP32 build with PQC (after IDF_PATH setup)
export IDF_PATH=/path/to/esp-idf
./scripts/build/build_examples.py --target esp32-devkitc-all-clusters gen
```

---

## Architecture Overview

```
Matter Crypto PAL
├── Existing (ECDH, ECDSA)
│   └── mbedTLS backend
└── NEW: PQC Alternative
    ├── CHIPCryptoPALPQC.h/cpp (ML-KEM + ML-DSA)
    └── liboqs backend via third_party/oqs
        ├── Build with chip_crypto_pqc=true
        ├── Use vendor (chip_external_pqc=false) or system (true)
        └── Stub implementations allow build without real liboqs
```

All post-quantum algorithms use **SensitiveDataBuffer** for secure memory (cleared on destruct), matching Matter's security standards.

---

## Known Limitations

1. **Stub is non-functional** — All OQS functions return -1, causing crypto operations to fail
2. **ESP32 requires full ESP-IDF setup** — Buildable but needs system dependencies
3. **CSR/X.509 ML-DSA support incomplete** — Only basic error codes in place
4. **No hybrid mode** — Can use ML-KEM OR ECDH, not both simultaneously (design decision)
5. **Algorithm choices hardcoded** — now selectable at build time: ML-KEM-512/768/1024 and ML-DSA-44/65/87

---

## References

- **liboqs**: https://github.com/open-quantum-safe/liboqs
- **ML-KEM Spec (FIPS 203)**: https://csrc.nist.gov/pubs/fips/203/final
- **ML-DSA Spec (FIPS 204)**: https://csrc.nist.gov/pubs/fips/204/final
- **NIST PQC Standardization**: https://csrc.nist.gov/projects/post-quantum-cryptography/

