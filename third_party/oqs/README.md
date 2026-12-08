# OQS-API shim for Matter PQC

Not liboqs. A small liboqs-shaped API (`include/oqs/oqs.h`, `stub/oqs_stub.c`: `OQS_KEM_*`, `OQS_SIG_*`,
`OQS_SIG_keypair_from_seed`) that forwards to real FIPS 203/204 code, built by `BUILD.gn`:

- **ML-KEM-512/768/1024** (`chip_pqc_kyber_k` = 2/3/4, default 512): PQClean `clean` on host; on ESP32
  the low-stack `mlkem-opt` IND-CPA/KEM layer with Keccak in IRAM.
- **ML-DSA-44/65/87** (`chip_pqc_dilithium_mode` = 2/3/5, default 44): mldsa-native, config in
  `mldsa_config/mldsa_config.h`; `MLD_CONFIG_REDUCE_RAM` on ESP32 (sign ~19 KB stack, runs inline on the CHIP task).
- RNG: `stub/randombytes_esp32.c` (`PQCLEAN_randombytes` → `esp_fill_random`) on ESP32.

`pqclean`, `mlkem-opt` and `mldsa-native` are symlinks into the surrounding thesis repo
(`../../../PQClean`, `../../../measure-esp/...`, `../../../liboqs/...`), so a plain clone of this repo
does not build with `chip_crypto_pqc=true`.

See `PQC_CHANGES.md` at the repo root for the full change list.
