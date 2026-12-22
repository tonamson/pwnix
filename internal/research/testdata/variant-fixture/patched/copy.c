#include <string.h>

void copy_name(char *dst, const char *src) {
    strncpy(dst, src, sizeof(dst) - 1);
}

int main(int argc, char **argv) {
    char buf[64];
    copy_name(buf, argv[0]);
    return 0;
}
