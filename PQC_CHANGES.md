# PQC in PASE, CASE and operational certificates: change list (`pqc-integration` vs `master`)

Hybrid post-quantum crypto for Matter, all guarded by `CHIP_CRYPTO_PQC`:

- **ML-KEM** is added to the ECDH (CASE) and SPAKE2+ (PASE) key exchanges.
- **ML-DSA** (with `chip_crypto_pqc_dilithium`) is used in two places:
  - as an extra signature in CASE Sigma2/Sigma3, made with an ML-DSA key certified in the NOC;
  - as an alt-signature on NOC/RCAC.

The defaults are ML-KEM-512 and ML-DSA-44. Other levels are selected as follows:

| Setting | Values | Algorithms |
|---|---|---|
| `chip_pqc_kyber_k` | 2 / 3 / 4 | ML-KEM-512/768/1024 |
| `chip_pqc_dilithium_mode` | 2 / 3 / 5 | ML-DSA-44/65/87 |

The CMake equivalents are `MATTERBENCH_PQC_KYBER_K` and `MATTERBENCH_PQC_DILITHIUM_MODE`. Both peers must use the same settings.

Classical crypto always stays in place: ECDH, SPAKE2+ and ECDSA still run and are checked. The device attestation chain (DAC/PAI/PAA) is unchanged and classical.

Part 1 covers what PQC needed. Part 2 covers benchmarking only.

---

# Part 1: Making PQC work

## 1.1 Build switches (GN + CMake)

- `src/crypto/crypto.gni`: new GN args
  ```gn
  chip_crypto_pqc = false            # master switch (ML-KEM in PASE + CASE)
  chip_crypto_pqc_dilithium = false  # hybrid ML-DSA: NOC/RCAC alt-sig, keystore seed, CASE signature
  chip_pqc_kyber_k = 2               # ML-KEM-512/768/1024 = 2/3/4
  chip_pqc_dilithium_mode = 2        # ML-DSA-44/65/87 = 2/3/5
  chip_example_omit_icac = false     # example issuer signs the NOC directly with the RCAC (no ICAC in Sigma2/3)
  chip_pqc_use_tcp = false           # initiator always runs CASE over TCP (no IP fragmentation)
  chip_external_pqc = false          # pkg-config liboqs instead of third_party/oqs (untested, see 1.2)
  ```
  > **Host:** `chip_crypto_pqc_dilithium` defaults to `false`. A chip-tool that talks to the ESP32
  > default build (ML-DSA on) needs `chip_crypto_pqc_dilithium=true` and the same K/mode. Otherwise it
  > issues a classical-only fabric and no ML-DSA is used. `out/chiptool_k2d2` is such a build.
- `src/crypto/BUILD.gn`
  - `crypto_buildconfig` exports `CHIP_CRYPTO_PQC`, `CHIP_CRYPTO_PQC_DILITHIUM`, `CHIP_PQC_KYBER_K`,
    `CHIP_PQC_DILITHIUM_MODE`, `CHIP_CONFIG_EXAMPLE_OMIT_ICAC` and `CHIP_PQC_USE_TCP` into `crypto/CryptoBuildConfig.h`.
  - `CHIPCryptoPALPQC.h` is added to `public_headers`.
  - `source_set("cryptopal_pqc")` holds `CHIPCryptoPALPQC.cpp` and `CHIPCryptoPALPQCSession.{h,cpp}` and
    depends on `//third_party/oqs:oqs` (or pkg-config liboqs with `chip_external_pqc`).
  - `static_library("crypto")` adds it as a `public_dep`. It is additive and does not replace mbedTLS/PSA.
- `config/esp32/components/chip/CMakeLists.txt` forwards the CMake variables to GN. All of them are
  defaults and can be overridden with `idf.py -D...`:

  | CMake variable | Default | GN arg |
  |---|---|---|
  | `MATTERBENCH_PQC` | TRUE | `chip_crypto_pqc` |
  | `MATTERBENCH_PQC_DILITHIUM` | `= MATTERBENCH_PQC` (so **ON** on ESP32) | `chip_crypto_pqc_dilithium` |
  | `MATTERBENCH_PQC_KYBER_K` | 2 | `chip_pqc_kyber_k` |
  | `MATTERBENCH_PQC_DILITHIUM_MODE` | 2 | `chip_pqc_dilithium_mode` |
  | `MATTERBENCH_CASE_INSTRUMENTATION` | FALSE | `chip_case_benchmark` (Part 2) |

  The app-level `-DCHIP_CRYPTO_PQC*`, `-DCHIP_PQC_KYBER_K=*`, `-DCHIP_PQC_DILITHIUM_MODE=*` and
  `-DCHIP_CASE_BENCHMARK=*` flags are **filtered out** of the GN build. GN defines them itself, and passing
  both gives "redefined (1 vs true)" errors.
- `examples/lighting-app/esp32/CMakeLists.txt` sets the matching app-side defines from the same
  `MATTERBENCH_*` variables: `CHIP_CRYPTO_PQC`, `CHIP_CRYPTO_PQC_DILITHIUM`, `CHIP_PQC_KYBER_K` and
  `CHIP_PQC_DILITHIUM_MODE`. Other components that include CASE headers then see the same struct layout.
  Only lighting-app does this, so use lighting-app for PQC on ESP32.

## 1.2 Vendored PQC backend (`third_party/oqs/`)

- `third_party/oqs/BUILD.gn` is a standalone, portable-C build of FIPS 203/204 code (no liboqs library, no BoringSSL):
  - **ML-KEM**: PQClean `crypto_kem/ml-kem-*/clean` on host. On ESP32 (`current_os == "freertos"`) the
    IND-CPA/KEM layer and Keccak come from `mlkem-opt/` (measure-esp's low-stack, malloc-free variant,
    Keccak permute in IRAM, `-O3`).
  - **ML-DSA**: `mldsa-native/` (liboqs' vendored copy), with config `mldsa_config/mldsa_config.h` and
    `MLD_CONFIG_REDUCE_RAM` on ESP32. The symbol prefix is `MLDSA_NATIVE44_` etc.
  - `pqclean`, `mlkem-opt` and `mldsa-native` are **symlinks** into the thesis repo (`../../../PQClean`,
    `../../../measure-esp/...`, `../../../liboqs/...`). A plain clone of this repo does not build with PQC on.
  - `-Wno-error=stack-usage=` is needed because the code keeps polynomial matrices in automatic storage,
    which exceeds Matter's `-Wstack-usage=8192`.
  - RNG: ESP32 gets `stub/randombytes_esp32.c`:
    ```c
    int PQCLEAN_randombytes(uint8_t *output, size_t n) { esp_fill_random(output, n); return 0; }
    ```
- `include/oqs/oqs.h` and `stub/oqs_stub.c` form a thin liboqs-shaped API: `OQS_KEM_new/keypair/encaps/decaps`,
  `OQS_SIG_new/keypair/sign/verify`, and the non-liboqs `OQS_SIG_keypair_from_seed`. It forwards to the
  selected level. Because of the shim-only macros and `OQS_SIG_keypair_from_seed`, `chip_external_pqc=true`
  (real liboqs) is untested and most likely does not compile.
- ML-KEM and ML-DSA are GN source_sets linked into the final binary. The `oqs` static library holds only the
  shim, so run `nm` on the linked app (e.g. `chip-tool`) to check for `PQCLEAN_MLKEM*` / `MLDSA_NATIVE*` symbols.

## 1.3 Crypto PAL wrappers (`src/crypto/`)

- `CHIPCryptoPALPQC.h`: new types and sizes
  ```cpp
  // per level, default ML-KEM-512 / ML-DSA-44 shown (CHIP_PQC_KYBER_NAME / CHIP_PQC_DILITHIUM_NAME)
  kKyber_PublicKey_Length = 800;  kKyber_PrivateKey_Length = 1632;
  kKyber_Ciphertext_Length = 768; kKyber_SharedSecret_Length = 32;
  kDilithium_PublicKey_Length = 1312; kDilithium_PrivateKey_Length = 2560; kDilithium_Signature_Length = 2420;
  kDilithium_Seed_Length = 32;
  class KyberPublicKey; class DilithiumPublicKey;
  class KyberKeypair { Initialize(); Encapsulate(const KyberPublicKey&, ct, ctLen, KyberSharedSecret&);
                       Decapsulate(ct, ctLen, KyberSharedSecret&); Pubkey(); Clear(); };
  class DilithiumKeypair { Initialize(); InitializeFromSeed(seed); Sign(); Verify() const; Pubkey(); Clear();
                           static VerifyRaw(pk, pkLen, msg, msgLen, sig, sigLen); };
  ```
  Keys are raw `uint8_t` arrays, and the destructors wipe them (`Clear()`).
- `CHIPCryptoPALPQC.cpp` implements the above on top of `oqs.h`. It is selected when `<oqs/oqs.h>` is found
  (`HAVE_OQS`) and has `static_assert`s on the sizes. Without the header, every call returns `CHIP_ERROR_UNSUPPORTED_CHIP_FEATURE`.
  - **ML-DSA stack placement**: with mldsa-native and REDUCE_RAM, ML-DSA-44 `sign()` needs about 19 KB of
    stack (the original pq-crystals reference Dilithium-3 needed about 78 KB). By default
    (`CHIP_PQC_DILITHIUM_STACK_SIZE == 0`) it runs inline on the CHIP task. A non-zero value makes
    `RunOnDeepStack()` (ESP32 only) spawn a short-lived FreeRTOS task with that stack and block on a semaphore.
  - ML-KEM also runs on the CHIP task. See 1.8 for the stack size.
- `CHIPCryptoPALPQCSession.{h,cpp}`: `IsPQCEnabled()`. The `CombineHybridSecrets()` / `HybridSharedSecret`
  helpers there are **unused** early scaffolding. CASE and PASE combine secrets as described in 1.4 and 1.5.
- `CHIPCryptoPALmbedTLSCert.cpp`: clearer errors for non-ECDSA certs, with no behavior change for valid certs
  (`CHIP_ERROR_UNSUPPORTED_SIGNATURE_TYPE` / `CHIP_ERROR_WRONG_KEY_TYPE` instead of `INTERNAL` / `INVALID_ARGUMENT`).
- Tests (all `GTEST_SKIP`ped or compiled out without PQC):
  - `TestChipCryptoPAL.cpp`: `TestKyber_EncapsulateDecapsulate`, `TestDilithium_SignVerify`, `TestDilithium_SeedKeygen`.
  - `src/credentials/tests/TestChipCert.cpp`: `TestChipCert_HybridMlDsaChain`.
  - PQC seed-key checks in `TestPersistentStorageOpKeyStore.cpp` and `TestFabricTable.cpp` (`kPqcSeedKeysPerFabric`).
  - PQC adjustments in `TestCASESession.cpp`.
  - 9 tests in `TestPASESession`.

## 1.4 PASE (`src/protocols/secure_channel/PASESession.{h,cpp}`)

**Why.** SPAKE2+ is P-256. A recorded commissioning could be broken later (harvest now, decrypt later), and the
PASE session carries Wi-Fi credentials, the CSR/NOC and the root certificate.

**Wire format.** Both messages are already hashed into `mCommissioningHash`. That hash becomes the SPAKE2+
context, which key confirmation (cA/cB) covers, so the passcode authenticates the ML-KEM public key and
ciphertext without an extra MAC. A MITM who swaps either one fails key confirmation.

| Message | New TLV | Size |
|---|---|---|
| PBKDFParamRequest (commissioner to device) | context tag 100 `kInitiatorKyberPubKey` | 800 B (ML-KEM-512) |
| PBKDFParamResponse (device to commissioner) | context tag 100 `kKyberCiphertext` | 768 B (ML-KEM-512) |

- `EstimateStructOverhead(...)` gets `kKyber_PublicKey_Length` (request) and `kKyber_Ciphertext_Length` (response).
- **Initiator, `SendPBKDFParamRequest`**: allocate `mKyber`, generate the keypair and append the public key.
- **Responder, `HandlePBKDFParamRequest`**: optionally parse tag 100 and check its size. If it is missing, it logs
  `[PQC] PASE PBKDFParamRequest: peer sent no ML-KEM-<n> pubkey; classical-only PASE`.
- **Responder, `SendPBKDFParamResponse`**: encapsulate to the peer key and append the ciphertext.
- **Initiator, `HandlePBKDFParamResponse`**: parse tag 100, then `Decapsulate(...)` (or log classical-only).
- **Key derivation, `DeriveSecureSession`**: the ML-KEM secret becomes the HKDF **salt** (it used to be empty):
  `session keys = HKDF(salt = K_mlkem, IKM = Ke_SPAKE2+, info = "SessionKeys")`. The salt is used instead of
  `SHA-256(Ke || K)` as in CASE, because `Ke` lives in an `HkdfKeyHandle` and cannot be exported on PSA builds.
- **DRAM fix (`PASESession.h`)**: `PASESession` sits inside the static `Server::sServer`, so inline ML-KEM state
  landed in `.bss` and caused `region 'dram0_0_seg' overflowed by 4792 bytes`. The state is now one heap pointer:
  ```cpp
  struct KyberState { Crypto::KyberKeypair keypair; Crypto::KyberPublicKey remotePubKey;
                      Crypto::KyberSharedSecret sharedSecret; bool remotePubKeyValid=false, secretReady=false; };
  KyberState * mKyber = nullptr;   // ~3.2 KB heap at ML-KEM-512, only while PASE runs
  ```
  `Clear()` zeroes the secret and frees the state. `DeriveSecureSession` runs from `Finish()` before
  `Clear()`, so the secret is still alive when it is needed.
- SPAKE2+ itself stays classical, so an attacker who breaks P-256 *during* the handshake is out of scope.
  A post-quantum PAKE is still open research. See also `PQC-ROADMAP.md` in the parent thesis repo.

## 1.5 CASE (`src/protocols/secure_channel/CASESession.{h,cpp}`)

- **Wire format**
  - Sigma1 tag 100 `kInitiatorKyberPubKey` carries the ML-KEM public key (800 B at ML-KEM-512).
  - Sigma2 tag 100 `kKyberCiphertext` carries the ciphertext (768 B at ML-KEM-512).
  - **TBS data** (signed by ECDSA and ML-DSA) adds tag 5 `kKyberPubKey` and tag 6 `kKyberCiphertext`. Stripping
    or swapping the ML-KEM shares therefore breaks the signatures. TBS buffers grow by `kTBSKyberOverhead`.
  - With ML-DSA, **TBE data** in Sigma2 and Sigma3 adds tag 6 `kDilithiumSignature`. Tag 5 (formerly an
    ephemeral ML-DSA public key) is retired.
- **State**: `mKyberKeypair`, `mKyberLocalPubKey`, `mKyberRemotePubKey`, `mKyberCiphertext`, `mKyberSharedSecret`
  and flags are kept **inline** in `CASESession`. Unlike PASE, CASE sessions are not statically embedded in `Server`.
- **Initiator, `SendSigma1`**: generate the ML-KEM keypair and send the public key.
- **Responder, `PrepareSigma2`**: store the peer public key if present (otherwise log classical-only), then
  encapsulate and call `MixKyberSharedSecretIntoMainSecret()`.
- **Initiator, `HandleSigma2`**: decapsulate and mix **before** deriving the Sigma2 TBE key.
- **`MixKyberSharedSecretIntoMainSecret()`** replaces the 32 B ECDH secret with `SHA-256(ECDH || ML-KEM)`
  (32 B). Every later `DeriveSigmaKey` and session-key HKDF is bound to both secrets.
- **Parsers**: `ParseSigma1` and `ParseSigma2` read tag 100 only if present, check its exact length
  (`CHIP_ERROR_INVALID_CASE_PARAMETER`), and set a `...Present` flag.
- **ML-DSA (with `chip_crypto_pqc_dilithium=true`)**
  - Signing uses the sender's **NOC-certified** ML-DSA key: `FabricTable::SignWithOpAltKeypair` (Sigma2), or the
    keystore or fabric table in `SendSigma3Data` (Sigma3). It signs the same TBS as the ECDSA signature.
  - Verification uses `DilithiumKeypair::VerifyRaw` against the peer NOC's alt public key, which
    `FabricTable::VerifyCredentials(..., outNocAltPublicKey)` returns. It runs after the ECDSA check.
  - It **fails closed**: if the peer's NOC certifies an ML-DSA key, the ML-DSA signature is mandatory.
    Classical fabrics skip it.
  - `EstimateStructOverhead` grows by `kDilithium_Signature_Length` only.
- **Sigma2 is built in place**: `PrepareSigma2` allocates the Sigma2 `PacketBuffer`, encrypts the TBE at its tail,
  and `EncodeSigma2` `memmove`s it into place. This saves a second ~7 KB buffer on ESP32. The separate
  `msgR2Encrypted` path is kept for unit tests.
- Under PQC the initiator acks Sigma2 immediately (`FlushAcks()` at the top of `HandleSigma2`), so the responder can
  free its ~7.3 KB retransmit buffer before the ~6.6 KB Sigma3 arrives.

## 1.6 ML-DSA in operational certificates and keystore

Only with `chip_crypto_pqc_dilithium=true` (`CHIP_PQC_NOC_ALTSIG` in `CHIPCert.h`).

- **Cert extensions** (`src/credentials/CHIPCert.{h,cpp}`, `CHIPCertToX509.cpp`, `GenerateChipX509Cert.cpp`):
  - Each NOC and RCAC also carries two non-critical extensions: the subject's ML-DSA public key
    (`kOID_PQC_AltPublicKey`) and the issuer's ML-DSA alt-signature (`kOID_PQC_AltSignature`).
  - The OIDs are private (UUID arc 2.25.…). They are deliberately not the X.509-2019 alt-key OIDs, because the
    alt-signature signs SHA-256 of the TBS *without* the alt-signature extension (`mAltTBSHash`), not the
    pre-TBS itself.
  - `kMaxCHIPCertLength` / `kMaxDERCertLength` grow by public key + signature + 64 B, so a NOC is about 4.1 KB at ML-DSA-44.
- **Chain validation** (`CHIPCert.cpp`): the ECDSA check always runs first. If the issuer has an ML-DSA key, the
  subject must carry a valid alt-signature (fail closed). The RCAC therefore decides per fabric whether the chain is
  hybrid, and a classical cert cannot be slipped under a hybrid root.
- **Device key**:
  - `PersistentStorageOperationalKeystore` stores a 32-byte ML-DSA seed per fabric under `f/<idx>/oq`
    (`DefaultStorageKeyAllocator::FabricOpAltKeySeed`). The keypair is re-derived with
    `DilithiumKeypair::InitializeFromSeed`.
  - `OperationalKeystore` gets the matching pending/commit/sign API.
  - `FabricTable` carries it through fail-safe commit and revert.
- **CSR**: `OperationalCredentialsCluster` puts the pending ML-DSA public key into NOCSRElements
  `vendor_reserved1`. This is a spec deviation. `kMaxNOCSRElementsLength` grows accordingly
  (`DeviceAttestationConstructor.h`).
- **Commissioner**:
  - `ExampleOperationalCredentialsIssuer` persists a root ML-DSA seed, regenerates the RCAC if it is not hybrid,
    and issues hybrid NOCs.
  - chip-tool (`CHIPCommand.cpp`) generates its own commissioner ML-DSA key.
  - With `chip_example_omit_icac`, no ICAC is issued, which saves one cert in Sigma2/3.
- **IM**: `CommandResponseSender` caps command response buffers at 2560 B under PQC. The largest is CSRResponse,
  about 1.7 KB. Without the cap, every response would malloc the full ~8.6 KB PQC buffer on ESP32.
- DAC/PAI/PAA (device attestation) are untouched and classical.

## 1.7 Message-size plumbing

The messages no longer fit in 1280 B. At K=2/D=2 the measured sizes are Sigma1 about 1 KB, Sigma3 6599 B and
Sigma2 about 7.5 KB. PBKDFParamRequest/Response are about 0.9 KB each.

- `src/system/SystemConfig.h`:
  - `CHIP_SYSTEM_CONFIG_PQC_PACKETBUFFER_CAPACITY_MAX` is computed from the level:
    - ML-KEM only: `1216 + ct` = **1984 B** at K=2.
    - With ML-DSA: `1600 + ct + (2*sig + pk + 64)` = **8584 B** at K=2/D=2.
  - Do not oversize it: on ESP32 PBUF_RAM every buffer is a contiguous heap allocation of that size, and 4096 B
    already caused `PacketBuffer: pool EMPTY`.
  - On non-LwIP platforms `CHIP_SYSTEM_CONFIG_PACKETBUFFER_CAPACITY_MAX` becomes 16384 (was 1583).
- `src/system/SystemPacketBuffer.{h,cpp}`: on LwIP with PBUF_RAM, `kMaxSizeWithoutReserve` becomes the PQC cap
  instead of `PBUF_POOL_BUFSIZE` (about 1.5 KB).
- `src/system/BUILD.gn`: `system_config_header` depends on `crypto:crypto_buildconfig`.
- `src/transport/raw/MessageHeader.h`: `kMaxIPPacketSizeBytes = 16384` under PQC (was 1280).
- Over UDP these messages rely on IP fragmentation. `chip_pqc_use_tcp` (initiator, `OperationalSessionSetup.cpp`)
  runs CASE over TCP instead. On ESP32 this needs `sdkconfig.tcp.defaults` (`CONFIG_ENABLE_TCP_TRANSPORT`,
  `CONFIG_MAX_LARGE_BUFFER_SIZE_BYTES=9000`). PASE stays on UDP/BLE.
- `src/inet/UDPEndPointImplLwIP.cpp`: send by `PBUF_REF` instead of copying the ~6.5 KB payload, and set the
  data length of flattened reassembled buffers.
- `src/ble/BtpEngine.cpp`, `src/platform/ESP32/nimble/BLEManagerImpl.cpp`: BLE commissioning fixes (lower BTP heap
  use, retry of the connection-parameter update that collides with BlueZ).

## 1.8 Stack, heap and ESP32 config

- `src/protocols/secure_channel/BUILD.gn`: `cflags += [ "-Wno-error=stack-usage=" ]` under `chip_crypto_pqc`.
- `examples/lighting-app/esp32/sdkconfig.defaults`:
  ```
  CONFIG_CHIP_TASK_STACK_SIZE=28672             # ML-KEM + ML-DSA-44 sign (~19 KB) inline on the CHIP task
  CONFIG_ESP_MAIN_TASK_STACK_SIZE=8192
  CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK=y
  CONFIG_USE_LWIP_PBUF_RAM_PACKETBUFFER=y       # heap-backed pbufs so the PQC PacketBuffer cap applies
  CONFIG_LWIP_IP6_REASSEMBLY=y                  # fragmented Sigma/PBKDF datagrams are otherwise dropped
  CONFIG_LWIP_IP4_REASSEMBLY=y
  CONFIG_LWIP_IP_REASS_MAX_PBUFS=10             # still fits one 6.6 KB Sigma3; bounds heap on fragment loss
  CONFIG_ESP_WIFI_STATIC_RX_BUFFER_NUM=6        # default 10; returns ~6.4 KB heap
  CONFIG_MRP_LOCAL_ACTIVE_RETRY_INTERVAL_FOR_WIFI_ETHERNET=1000   # avoid piles of 7 KB retransmits
  CONFIG_EVENT_LOGGING_CRIT_BUFFER_SIZE=1024
  CONFIG_COMPILER_OPTIMIZATION_PERF=y           # -O2, silent asserts, matches measure-esp
  CONFIG_LOG_DEFAULT_LEVEL_ERROR=y              # hides the [PQC] ChipLogProgress lines on the device
  ```
- `sdkconfig.tcp.defaults`: overlay for the CASE-over-TCP build (see 1.7).
- `examples/lighting-app/esp32/platformio.ini` (new): `esp32pqc` env (espidf framework).

## 1.9 Backward compatibility and known limitations

- A PQC device talking to a stock peer falls back to classical-only ML-KEM, and logs `[PQC] ...` lines saying so.
  On a **hybrid fabric** (ML-DSA RCAC) there is no fallback: missing ML-DSA signatures or alt-signatures are rejected.
- **Downgrade**:
  - In CASE the ML-KEM shares are in the signed TBS, so stripping them breaks the signatures.
  - **PASE is not downgrade-resistant**: an active attacker can strip tag 100 and the classical fallback is
    accepted. A "PQC required" policy flag is not implemented.
- The ML-KEM/ML-DSA code (PQClean, mlkem-opt, mldsa-native) has had no ESP32-specific side-channel review.
- The CASE combiner is a plain `SHA-256(ECDH || ML-KEM)`, not a labelled KDF.
- The alt-signature extensions use private OIDs and are not interoperable with X.509-2019 alt-key tooling.
- No CI: the PQC tests are skipped unless built with `chip_crypto_pqc=true`.

---

# Part 2: Benchmarking changes (not needed for PQC to function)

All of this is compiled out unless `MATTERBENCH_CASE_INSTRUMENTATION=TRUE` (GN arg `chip_case_benchmark`, define
`CHIP_CASE_BENCHMARK`). The ESP32 is the **responder** in both handshakes, so it measures itself with the GPIO
DONE/BUSY handshake and the `MEASURE_*` serial protocol that the Raspberry Pi (`measure/measure.py`) understands.

## 2.1 Build switch

- `src/protocols/secure_channel/BUILD.gn`: `declare_args() { chip_case_benchmark = false }`, `defines = [ "CHIP_CASE_BENCHMARK=..." ]`.
- `config/esp32/components/chip/CMakeLists.txt`: `MATTERBENCH_CASE_INSTRUMENTATION` → `chip_case_benchmark`, app-level define filtered out (1.1).
- `examples/lighting-app/esp32/CMakeLists.txt`:
  - Adds `-DCHIP_CASE_BENCHMARK=1/0`.
  - Adds `measure-esp/components/measure_trigger` to `EXTRA_COMPONENT_DIRS` (`measure_done_busy()`,
    `measure_done_complete()`, `measure_printf()`).

## 2.2 Protocol hooks (stack side)

`extern "C"` hooks declared and called under `#if CHIP_CASE_BENCHMARK`:

| File | Hook | Placement |
|---|---|---|
| `CASESession.cpp` | `MatterCaseBenchmarkOnResponderSigma1Start()` | top of `HandleSigma1_and_SendSigma2` |
| `CASESession.cpp` | `MatterCaseBenchmarkOnResponderSessionEstablished()` | `HandleSigma3c`, just before `Finish()` |
| `PASESession.cpp` | `MatterPaseBenchmarkOnResponderStart()` | top of `HandlePBKDFParamRequest` |
| `PASESession.cpp` | `MatterPaseBenchmarkOnResponderSessionEstablished()` | `HandleMsg3`, just before `Finish()` |
| both | `MatterBenchmarkOnSessionClear()` | `Clear()`: reports an aborted handshake |
| both | `MatterBenchmarkMark("rx_*" / "tx_*")` | after each message is received and before each is sent |

## 2.3 Firmware (`examples/lighting-app/esp32/main/`)

- `CaseBenchmarkHooks.cpp` (an empty translation unit unless `CHIP_CASE_BENCHMARK` is set):
  - `BenchStart()` sets DONE=busy, takes a timestamp, and snapshots heap and FreeRTOS tasks.
  - `BenchEnd(algorithm, parameter, kyberK, dilithiumMode)` reports cycles, time, heap/RAM deltas and the
    collected marks (`MEASURE_MARKS`), then sets DONE=complete.
  - Algorithm tags are `MATTER_CASE` and `MATTER_PASE`. Parameters:
    - CASE: `PQC-MLKEM<k>-MLDSA<n>`, `PQC-MLKEM<k>` or `Classical-P256`.
    - PASE: `PQC-MLKEM<k>` or `Classical-P256`. PASE has no ML-DSA.
  - `MatterBenchmarkOnSessionClear()` prints `MEASURE_ABORT algorithm=… duration_us=…` and releases DONE if a
    handshake started but never finished, so failed attempts show up and do not leave DONE stuck busy.
  - Task snapshot and marks are **heap**-allocated, not static, to save `.dram0.bss`.
  - `MeasureStartUartRx()` starts `MeasureUartRxTask` (2560 B stack) once. It runs from the CASE end hook and from
    `OnSessionClear`, so it holds no heap during handshakes, and after a failure the Pi can still factory-reset.
    It listens on UART2 (the Pi) for `matter device factoryreset`.
- `main.cpp`: at boot, under `#if CHIP_CASE_BENCHMARK`, it calls `measure_trigger_init(); measure_done_complete();`.
- `main/CMakeLists.txt`: the hooks are referenced only from `libCHIP.a`, which is linked after `libmain.a`, so
  `-Wl,--undefined=` forces in `MatterCaseBenchmarkOnResponderSigma1Start`,
  `MatterCaseBenchmarkOnResponderSessionEstablished`, `MatterPaseBenchmarkOnResponderStart`,
  `MatterPaseBenchmarkOnResponderSessionEstablished` and `MatterBenchmarkMark`.
- `sdkconfig.defaults`: `CONFIG_FREERTOS_USE_TRACE_FACILITY=y`, `CONFIG_FREERTOS_GENERATE_RUN_TIME_STATS=y`.
- `bench_pairing.sh` (repo root): repeated BLE-WiFi pairing loop with chip-tool. It checks that BlueZ applies the
  6 s supervision timeout (`/etc/bluetooth/main.conf` `[LE] ConnectionSupervisionTimeout=600`).

## 2.4 Outside this repo (`/home/j4yj4y/master`)

- `measure/measure.py`:
  - One commissioning yields **two** DONE windows (PASE, then CASE).
  - `--factory-reset` is skipped after a `MATTER_PASE` window, so use `--cycles 2N` for N commissionings.
  - A `MEASURE_ABORT` line marks the window as aborted (not a measurement).
- `measure-analysis/analysis.py`: `add_combined_handshake_rows()` pairs each `MATTER_PASE` run with the next
  `MATTER_CASE` run into a `MATTER_PASE+CASE` row (summed `energy_mJ` and `duration_s`). `test_combine.py` is a self-check.
- "PASE+CASE" is the sum of the two handshake windows only. It excludes attestation, NOC install and network setup.

## 2.5 Build & verify (host)

```bash
source scripts/activate.sh
ninja -C out/chiptool_k2d2 chip-tool chip-all-clusters-app
./out/chiptool_k2d2/chip-all-clusters-app --KVS /tmp/app.kvs &
./out/chiptool_k2d2/chip-tool pairing onnetwork 200 20202021
```

Expect `[PQC] PASE ...` lines (pubkey sent/received, encapsulate/decapsulate, "mixed ML-KEM-512 shared secret"),
then the `[PQC] CASE ...` lines. ESP32: see `PQC_ESP32_BUILD_GUIDE.md`.
