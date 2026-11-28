# Running Matter with PQC Enabled

> **Current state (supersedes older details below):** the backend is the in-tree OQS-API shim in
> `third_party/oqs/` over PQClean / mlkem-opt (ML-KEM) and mldsa-native (ML-DSA), with no BoringSSL and no
> liboqs library. The default level is ML-KEM-512 / ML-DSA-44, selectable via `chip_pqc_kyber_k` = 2/3/4 and
> `chip_pqc_dilithium_mode` = 2/3/5 (CMake: `MATTERBENCH_PQC_KYBER_K` / `MATTERBENCH_PQC_DILITHIUM_MODE`).
> See `PQC_CHANGES.md` for the authoritative change list.

## Quick Start: PQC-Enabled Server

To build and run a Matter server with **ML-KEM-512 and ML-DSA-44 support**:

```bash
cd /home/j4yj4y/master/connectedhomeip
source scripts/activate.sh

# Build with PQC enabled (includes real ML-KEM + ML-DSA)
gn gen out/pqc_server --args='\
  chip_crypto="mbedtls" \
  chip_crypto_pqc=true \
  chip_external_pqc=false \
  target_os="linux" \
  target_cpu="x64" \
  chip_enable_dbus=false'

ninja -C out/pqc_server chip-tool

# Run the server
./out/pqc_server/chip-tool server
```

## What's Now Using PQC

When compiled with `chip_crypto_pqc=true`, the server includes:

✅ **ML-KEM-512** — Post-quantum Key Encapsulation Mechanism (KEM)
- Used for session key establishment alongside ECDH
- Ciphertext size: 768 bytes (ML-KEM-512; 1088 / 1568 at 768 / 1024)
- Shared secret: 32 bytes

✅ **ML-DSA-44** — Post-quantum Digital Signature
- Used for device attestation and message signing
- Signature size: 2420 bytes (ML-DSA-44; 3309 / 4627 at 65 / 87)
- Public key size: 1312 bytes (ML-DSA-44; 1952 / 2592 at 65 / 87)

✅ **Hybrid Mode** — Combines classical ECDH + quantum-safe ML-KEM
- Final session key = ECDH secret (32B) || ML-KEM secret (32B) = 64 bytes
- Backwards compatible: if peer doesn't support ML-KEM, falls back to ECDH alone
- Quantum-resistant even if ECDH is broken

## How It Works

### Session Establishment (CASE Protocol)

```
Initiator                         Responder
   |                               |
   |-------- Sigma 1 ------->|  (Send ephemeral ECDH + ML-KEM pubkeys)
   |                         |
   |<------- Sigma 2 --------|  (Send responder pubkeys + ML-KEM ciphertext)
   |                         |
   |-------- Sigma 3 ------->|  (Send confirmation)
   |
   v (Shared secret = ECDH || ML-KEM)
```

**Sigma 1** (Initiator → Responder):
- Initiator ephemeral ECDH public key (65 bytes)
- Initiator ephemeral ML-KEM public key (800 bytes at ML-KEM-512)
- Random nonce, session ID, etc.

**Sigma 2** (Responder → Initiator):
- Responder ephemeral ECDH public key (65 bytes)
- Responder ephemeral ML-KEM encapsulation ciphertext (768 bytes at ML-KEM-512)
- Encrypted certificate chain + ML-DSA signature

**Sigma 3** (Initiator → Responder):
- Confirmation that key agreement succeeded

### Device Attestation

When provisioning or verifying device identity:

✅ **Certificate Signing** — Uses ML-DSA instead of ECDSA
- Operational certificates signed with ML-DSA-44
- NOC (Node Operational Certificate): 2420-byte signature (ML-DSA-44)
- Supports hybrid chains: Root → Intermediate → Device

✅ **Signature Verification** — All signatures verified with ML-DSA
- Validates message authenticity using quantum-safe scheme
- Protects against future cryptanalytic breaks

## Protocol Compatibility

### PQC to PQC (Full quantum safety):
- Both peers support ML-KEM + ML-DSA
- Session uses hybrid ECDH+ML-KEM key agreement
- Signatures verified with ML-DSA
- ✅ Quantum-resistant

### PQC to Non-PQC (Graceful degradation):
- PQC server can communicate with ECDH-only clients
- Falls back to ECDH-only key agreement (no ML-KEM)
- Uses ECDSA signatures (no ML-DSA)
- ⚠️ Classically secure but not quantum-resistant

### Forcing PQC-Only Mode (Future):
- Set `chip_crypto_pqc_mandatory=true` (not yet implemented)
- Rejects connections that don't support ML-KEM/ML-DSA
- Ensures quantum-safe communications

## Verifying PQC is Active

Check that real crypto is compiled in (not stubs):

```bash
# Should show ML-KEM symbols from PQClean
nm ./out/pqc_server/libChipCrypto.a | grep -i mlkem

# Should show ML-DSA symbols from mldsa-native
nm ./out/pqc_server/libChipCrypto.a | grep DILITHIUM
```

Output shows functions like:
```
PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair
PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc
PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec
```

## Performance Considerations

**ML-KEM Performance** (on typical x64 host):
- Keypair generation: ~1ms
- Encapsulation: ~1ms
- Decapsulation: ~1ms

**ML-DSA Performance** (on typical x64 host):
- Keypair generation: ~5-10ms
- Signing: ~5-10ms per message
- Verification: ~2-5ms per signature

**Network Impact**:
- Sigma 1 message: ~1300 bytes (vs ~200 for ECDH-only)
- Sigma 2 message: ~1300 bytes (vs ~300 for ECDH-only)
- Certificate chain size: 3x larger (ML-DSA signatures)

## Build Options Reference

| Flag | Value | Effect |
|------|-------|--------|
| `chip_crypto_pqc` | `true` / `false` | Enable PQC crypto layer |
| `chip_external_pqc` | `true` / `false` | Use system liboqs (true) vs vendored (false) |
| `chip_enable_dbus` | `true` / `false` | Enable D-Bus support (requires libglib2.0) |
| `target_os` | `linux` / `esp32` | Platform |
| `target_cpu` | `x64` / `arm64` / etc | CPU architecture |

## Example: Building for Different Platforms

### Linux x64 (Host/Development)
```bash
gn gen out/host_pqc --args='\
  chip_crypto="mbedtls" chip_crypto_pqc=true chip_external_pqc=false \
  target_os="linux" target_cpu="x64" chip_enable_dbus=false'
```

### Linux ARM64 (e.g., Raspberry Pi)
```bash
gn gen out/arm64_pqc --args='\
  chip_crypto="mbedtls" chip_crypto_pqc=true chip_external_pqc=false \
  target_os="linux" target_cpu="arm64" chip_enable_dbus=false'
```

### ESP32 (Embedded)
```bash
export IDF_PATH=/path/to/esp-idf
gn gen out/esp32_pqc --args='\
  chip_crypto="mbedtls" chip_crypto_pqc=true chip_external_pqc=false \
  target_os="esp32" target_cpu="x64"'
```

## Troubleshooting

### "gdbus-codegen not found"
→ Use `chip_enable_dbus=false` or install libglib2.0-dev

### Build fails with ML-KEM symbol errors
→ Ensure the `third_party/oqs/pqclean` (and on ESP32 `mlkem-opt`) symlinks resolve

### Build fails with ML-DSA symbol errors  
→ Ensure the `third_party/oqs/mldsa-native` symlink resolves

### Crypto operations slow
→ Normal for first-time PQC operations. Performance improves with hardware acceleration (future work).

## Next Steps

1. **Run a basic server** — Try the quick start command above
2. **Commission a device** — Use `chip-tool` to join a Matter network
3. **Monitor performance** — Check `/memories/repo/pqc_performance.md` for benchmarks
4. **Test inter-operability** — Connect PQC and non-PQC devices to verify fallback

## References

- **ML-KEM (FIPS 203)**: https://csrc.nist.gov/pubs/fips/203/final
- **ML-DSA (FIPS 204)**: https://csrc.nist.gov/pubs/fips/204/final
- **NIST PQC**: https://csrc.nist.gov/projects/post-quantum-cryptography/
