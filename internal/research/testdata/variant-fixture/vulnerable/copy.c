#include <string.h>

void copy_name(char *dst, const char *src) {
    strcpy(dst, src);
}

int main(int argc, char **argv) {
    char buf[64];
    copy_name(buf, argv[0]);
    return 0;
}
