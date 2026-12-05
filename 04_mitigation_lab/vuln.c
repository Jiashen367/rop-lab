#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Global writable buffer in .bss for shellcode/data staging tests */
char g_buf[256];

void secret_win(void) {
    puts("MITIGATION_BYPASSED: reached secret_win()");
    fflush(stdout);
    _exit(0);
}

void vuln(void) {
    char local_buf[64];
    printf("buf=%p secret=%p\n", (void *)local_buf, (void *)secret_win);
    fflush(stdout);
    ssize_t n = read(0, local_buf, 256);
    if (n > 0) {
        size_t copy_len = (size_t)n < sizeof(g_buf) ? (size_t)n : sizeof(g_buf);
        memcpy(g_buf, local_buf, copy_len);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);
    vuln();
    puts("NORMAL_RETURN");
    return 0;
}
