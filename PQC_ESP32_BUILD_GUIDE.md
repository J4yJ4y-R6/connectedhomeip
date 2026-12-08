# Building & Running Matter lighting-app on ESP32 with hybrid PQC

How to build and flash the Matter `lighting-app` example to an ESP32 and commission and control it with `chip-tool`,
with the hybrid post-quantum handshakes from this fork active on both sides. For what changed in the code, see
`PQC_CHANGES.md`.

## What runs where

- **PASE** (BLE commissioning): SPAKE2+ plus ML-KEM. The commissioner sends an ML-KEM public key in
  PBKDFParamRequest, and the device encapsulates and returns the ciphertext in PBKDFParamResponse. The ML-KEM
  secret is the HKDF salt of the session keys.
- **CASE** (operational sessions): ECDH plus ML-KEM.
  - The initiator (chip-tool) generates the ML-KEM keypair, sends the public key in Sigma1, and decapsulates.
  - The responder (ESP32) encapsulates and returns the ciphertext in Sigma2.
  - The session secret becomes `SHA-256(ECDH || ML-KEM)`. The ML-KEM shares are also signed in the Sigma TBS.
- **ML-DSA** (on by default on ESP32):
  - Sigma2 and Sigma3 carry an extra ML-DSA signature, made with the sender's ML-DSA key certified in its NOC.
  - NOC and RCAC carry an ML-DSA public key and an issuer ML-DSA alt-signature.
  - The device keeps a per-fabric ML-DSA seed in its operational keystore.
- **Classical**: ECDSA/ECDH/SPAKE2+ always still run. The DAC/PAI/PAA attestation chain is unchanged.
- **Interoperability**: a non-PQC peer interoperates only on a classical fabric. Under a hybrid (ML-DSA) RCAC,
  missing ML-DSA signatures or alt-signatures are rejected.
- **Backend**: `third_party/oqs/` builds ML-KEM from PQClean (on ESP32 with the mlkem-opt IND-CPA/Keccak layer)
  and ML-DSA from mldsa-native (`MLD_CONFIG_REDUCE_RAM`). The sources are symlinks into sibling directories of the
  thesis repo (`../../../PQClean`, `../../../measure-esp/...`, `../../../liboqs/...`), so a plain clone of this
  repo alone does not build with PQC.

**Use lighting-app.** `config/esp32/components/chip/CMakeLists.txt` turns PQC on by default for every ESP32
example. Only `examples/lighting-app/esp32` also sets the matching app-wide defines and the sdkconfig tuning.

## 1. Install ESP-IDF

```bash
git clone -b v5.5.1 --recursive --depth 1 --shallow-submodule \
  https://github.com/espressif/esp-idf.git ~/esp-idf
cd ~/esp-idf && ./install.sh
```

Use v5.5.1. On IDF ≥ v6.0, `config/esp32/components/chip/CMakeLists.txt` switches to the PSA Crypto backend,
which has not been tested with PQC.

## 2. Activate environments (every new shell, in this order)

```bash
source ~/esp-idf/export.sh
source /home/j4yj4y/master/connectedhomeip/scripts/activate.sh
export IDF_CCACHE_ENABLE=1
```

The build directory is configured with the pigweed venv Python, so `idf.py` refuses to run with only the IDF Python.

## 3. Build lighting-app for ESP32

```bash
cd /home/j4yj4y/master/connectedhomeip/examples/lighting-app/esp32
idf.py set-target esp32
idf.py build
```

Build options. All are defaults and can be overridden with `-D`:

| CMake variable | Default | Effect |
|---|---|---|
| `MATTERBENCH_PQC` | TRUE | ML-KEM in PASE/CASE (`chip_crypto_pqc`) |
| `MATTERBENCH_PQC_DILITHIUM` | = `MATTERBENCH_PQC` | hybrid ML-DSA (`chip_crypto_pqc_dilithium`) |
| `MATTERBENCH_PQC_KYBER_K` | 2 | ML-KEM-512/768/1024 = 2/3/4 |
| `MATTERBENCH_PQC_DILITHIUM_MODE` | 2 | ML-DSA-44/65/87 = 2/3/5 |
| `MATTERBENCH_CASE_INSTRUMENTATION` | FALSE | PASE/CASE energy benchmark hooks |

Example: `idf.py -DMATTERBENCH_PQC_KYBER_K=3 -DMATTERBENCH_PQC_DILITHIUM_MODE=3 build`. Run `idf.py fullclean`
when you change a level, and build chip-tool with the same levels (step 5).

For CASE over TCP instead of fragmented UDP, use a separate build dir with the TCP overlay. chip-tool must then
be built with `chip_pqc_use_tcp=true` (e.g. `out/chiptool_k2d2_tcp`):

```bash
idf.py -B build-tcp -DSDKCONFIG=build-tcp/sdkconfig \
  -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.tcp.defaults" build
```

If the build can't find the ML-KEM/ML-DSA sources, check that the `third_party/oqs/` symlinks (`pqclean`,
`mlkem-opt`, `mldsa-native`) still resolve.

What `sdkconfig.defaults` changes for PQC, and why:

| Setting | Why |
|---|---|
| `CONFIG_CHIP_TASK_STACK_SIZE=28672` | ML-KEM and ML-DSA-44 sign (~19 KB) run inline on the CHIP task |
| `CONFIG_USE_LWIP_PBUF_RAM_PACKETBUFFER=y` | heap-backed PacketBuffers, sized by `CHIP_SYSTEM_CONFIG_PQC_PACKETBUFFER_CAPACITY_MAX` (8584 B at K2/D2) |
| `CONFIG_LWIP_IP{4,6}_REASSEMBLY=y`, `CONFIG_LWIP_IP_REASS_MAX_PBUFS=10` | Sigma2/3 (about 7.5 / 6.6 KB) arrive IP-fragmented |
| `CONFIG_ESP_WIFI_STATIC_RX_BUFFER_NUM=6` | returns ~6.4 KB of heap for the CASE peak |
| `CONFIG_MRP_LOCAL_ACTIVE_RETRY_INTERVAL_FOR_WIFI_ETHERNET=1000` | avoids piles of 7 KB retransmits in the heap |
| `CONFIG_LOG_DEFAULT_LEVEL_ERROR=y` | benchmark setting; **hides the `[PQC]` log lines** (see step 8) |

## 4. Flash and monitor

```bash
idf.py -p /dev/ttyUSB0 erase_flash
idf.py -p /dev/ttyUSB0 flash monitor
```

Adjust `/dev/ttyUSB0` to your serial port. `Ctrl+]` exits the monitor.

## 5. Build chip-tool with matching PQC settings

chip-tool must use the **same** settings as the ESP32 build, including `chip_crypto_pqc_dilithium=true`. On host
this switch defaults to `false`, and without it chip-tool issues a classical-only fabric and no ML-DSA is used.
`out/chiptool_k2d2` already has the right args:

```bash
cd /home/j4yj4y/master/connectedhomeip
ninja -C out/chiptool_k2d2 chip-tool
```

Clean build:

```bash
gn gen out/chiptool_k2d2 --args='chip_crypto="mbedtls" chip_crypto_pqc=true chip_external_pqc=false
  chip_crypto_pqc_dilithium=true chip_pqc_kyber_k=2 chip_pqc_dilithium_mode=2'
ninja -C out/chiptool_k2d2 chip-tool
```

With gcc 16, a fresh out dir can fail in libwebsockets (`-Werror=discarded-qualifiers`). This is unrelated to PQC;
add `treat_warnings_as_errors=false`.

## 6. Commission the device (BLE + Wi-Fi)

```bash
out/chiptool_k2d2/chip-tool pairing ble-wifi 1 <YOUR_WIFI_SSID> <YOUR_WIFI_PASSWORD> 20202021 3840
```

Node id `1`, setup PIN `20202021` and discriminator `3840` are the Matter example defaults.

If BLE drops during commissioning (HCI 0x08), set `ConnectionSupervisionTimeout=600` under `[LE]` in
`/etc/bluetooth/main.conf`. `bench_pairing.sh` runs repeated pairings and checks this setting.

## 7. Control it

```bash
out/chiptool_k2d2/chip-tool onoff on 1 1
out/chiptool_k2d2/chip-tool onoff off 1 1
```

## 8. Verify PQC actually engaged

- **chip-tool stdout** (initiator) shows `[PQC] PASE ...` lines during commissioning (ML-KEM public key sent,
  ciphertext decapsulated, "mixed ML-KEM-512 shared secret into session-key derivation"). Later it shows
  `[PQC] CASE ...` lines (`CASE Sigma1: generating ML-KEM-512 initiator keypair`, decapsulation, mixing).
- **ESP32** (responder) logs the mirrored encapsulate and mix lines. They are `ChipLogProgress`, so they are hidden
  by the default `CONFIG_LOG_DEFAULT_LEVEL_ERROR=y`. Raise the log level (e.g. `idf.py menuconfig`, or drop that
  line) to see them.
- With `MATTERBENCH_CASE_INSTRUMENTATION=TRUE`, the `MEASURE_META` parameter names the variant
  (`PQC-MLKEM512-MLDSA44`, `PQC-MLKEM512` or `Classical-P256`).

If you see no `[PQC]` lines, check:
- that the flashed binary was rebuilt;
- that chip-tool is the `out/chiptool_k2d2` build;
- that both use the same `chip_crypto_pqc_dilithium` setting and the same levels.

## Known limitations

- PASE is not downgrade-resistant: an active attacker can strip the ML-KEM tag. CASE signs the ML-KEM shares.
- The ML-KEM/ML-DSA sources live outside this repo (sibling directories, not a submodule).
- Other ESP32 examples get `chip_crypto_pqc=true` without lighting-app's app-wide defines and sdkconfig tuning.
  Use lighting-app.
- No CI: the PQC tests are skipped unless built with `chip_crypto_pqc=true`. They are listed in `PQC_CHANGES.md` 1.3.
