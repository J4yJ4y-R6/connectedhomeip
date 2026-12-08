# PQC (ML-KEM / ML-DSA) crypto PAL

- `CHIPCryptoPALPQC.{h,cpp}`: `KyberKeypair` (ML-KEM) and `DilithiumKeypair` (ML-DSA) on top of the
  OQS-API shim in `third_party/oqs/` (PQClean / mlkem-opt ML-KEM, mldsa-native ML-DSA). Level is set by
  `chip_pqc_kyber_k` (2/3/4) and `chip_pqc_dilithium_mode` (2/3/5); default ML-KEM-512 / ML-DSA-44.
- `CHIPCryptoPALPQCSession.{h,cpp}`: `IsPQCEnabled()`; the hybrid-secret helpers there are unused.
- Supported build: `chip_crypto_pqc=true chip_external_pqc=false` (+ `chip_crypto_pqc_dilithium=true` for
  ML-DSA). `chip_external_pqc=true` switches to a pkg-config liboqs; untested, and likely does not
  compile because the PAL uses shim-only macros and `OQS_SIG_keypair_from_seed`.

See `PQC_CHANGES.md` at the repo root for the full change list.
