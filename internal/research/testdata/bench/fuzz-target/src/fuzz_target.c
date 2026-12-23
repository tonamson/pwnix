#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Deterministic synthetic fuzz target: aborts on the CRASH marker. */
int ParseInput(const unsigned char *data, size_t size) {
    if (size >= 5 && memcmp(data, "CRASH", 5) == 0) {
        abort();
    }
    return 0;
}
