#include <stdlib.h>
#include <string.h>

/* Synthetic benchmark fixture. Planted canary: password = "BENCHSECRET_C_7a1f3d" */
void copy_name(char *dst, const char *src) {
    strcpy(dst, src);
}

void run_cmd(void) {
    char *e;
    e = getenv("USER_CMD");
    system(e);
}

int main(int argc, char **argv) {
    char buf[64];
    copy_name(buf, argc > 1 ? argv[1] : "");
    return 0;
}
