#include <stddef.h>
#include <stdint.h>

__attribute__((visibility("default"), noinline))
uint32_t companion_fold_tag(const uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t h = seed ^ 0x811C9DC5u;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint32_t)buf[i];
        h *= 0x01000193u;
        h = (h << 13) | (h >> 19);
        h += 0x9E3779B9u;
    }
    h ^= h >> 16;
    h *= 0x85EBCA6Bu;
    h ^= h >> 13;
    h *= 0xC2B2AE35u;
    h ^= h >> 16;
    return h;
}
