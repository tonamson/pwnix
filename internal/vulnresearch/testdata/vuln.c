#include <string.h>

int parse_input(const char *data, size_t len) {
    char buf[16];
    if (len > 0) {
        memcpy(buf, data, len);
    }
    return (unsigned char)buf[0];
}
