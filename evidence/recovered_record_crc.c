#include <stdint.h>
#include <stddef.h>
uint64_t record_crc(const unsigned char *data, size_t length)
{
    uint64_t state = UINT64_C(0x0);
    for (size_t n = 0; n < length; ++n) {
        state ^= data[n];
        for (unsigned i = 0; i < 8; ++i) {
            const uint64_t bit = state & UINT64_C(1);
            state >>= 1;
            if (bit) state ^= UINT64_C(0xedb88320);
        }
        state ^= UINT64_C(0xd202ef8d);
    }
    return state;
}
