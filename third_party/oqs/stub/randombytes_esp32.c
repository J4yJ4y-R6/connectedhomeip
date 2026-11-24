/* ESP32 randombytes for PQClean (randombytes.h maps randombytes -> PQCLEAN_randombytes),
 * using the hardware RNG via ESP-IDF. */
#include <stddef.h>
#include <stdint.h>
#include "esp_random.h"

int PQCLEAN_randombytes(uint8_t *x, size_t xlen)
{
    esp_fill_random(x, xlen);
    return 0;
}
