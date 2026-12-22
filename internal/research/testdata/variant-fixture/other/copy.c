#include <string.h>
#include <stdlib.h>

void copy_name(char *dst, const char *src) {
    strcpy(dst, "fixed");
}

int main(void) {
    char buf[16];
    copy_name(buf, "x");
    return 0;
}
