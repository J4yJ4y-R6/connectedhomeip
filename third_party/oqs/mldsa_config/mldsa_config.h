/* mldsa-native config for the Matter OQS shim (passed as MLD_CONFIG_FILE).
 * Sources: mldsa-native/ (liboqs's vendored mldsa-native, same for all levels).
 * SHAKE comes from PQClean common/fips202.c, randomness from PQCLEAN_randombytes. */
#ifndef CHIP_MLDSA_CONFIG_H
#define CHIP_MLDSA_CONFIG_H

#ifndef CHIP_PQC_DILITHIUM_MODE
#define CHIP_PQC_DILITHIUM_MODE 2
#endif
#if CHIP_PQC_DILITHIUM_MODE == 2
#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_NAMESPACE_PREFIX MLDSA_NATIVE44
#elif CHIP_PQC_DILITHIUM_MODE == 3
#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NAMESPACE_PREFIX MLDSA_NATIVE65
#else
#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX MLDSA_NATIVE87
#endif

/* ESP32: keep matrix/vectors packed and expand on demand (PQClean clean needs
 * ~50 KB stack for ML-DSA-44 sign, more than the heap has free during CASE). */
#ifdef ESP_PLATFORM
#define MLD_CONFIG_REDUCE_RAM
#endif

/* Plain C Keccak, no x4 batching. */
#define MLD_CONFIG_SERIAL_FIPS202_ONLY
#define MLD_CONFIG_FIPS202_CUSTOM_HEADER "fips202.h"
#define MLD_CONFIG_FIPS202X4_CUSTOM_HEADER "fips202.h" /* unused with SERIAL_FIPS202_ONLY */
#define mld_shake128ctx shake128incctx
#define mld_shake128_init shake128_inc_init
#define mld_shake128_absorb shake128_inc_absorb
#define mld_shake128_finalize shake128_inc_finalize
#define mld_shake128_squeeze shake128_inc_squeeze
#define mld_shake128_release shake128_inc_ctx_release
#define mld_shake256ctx shake256incctx
#define mld_shake256_init shake256_inc_init
#define mld_shake256_absorb shake256_inc_absorb
#define mld_shake256_finalize shake256_inc_finalize
#define mld_shake256_squeeze shake256_inc_squeeze
#define mld_shake256_release shake256_inc_ctx_release
#define mld_shake256 shake256

#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
int PQCLEAN_randombytes(uint8_t *output, size_t n);
static inline int mld_randombytes(uint8_t *ptr, size_t len) { return PQCLEAN_randombytes(ptr, len); }
#endif

#endif /* CHIP_MLDSA_CONFIG_H */
