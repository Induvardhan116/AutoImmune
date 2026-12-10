#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void handle_packet(uint32_t count, const char *data) {
    // VULNERABLE: 16-bit integer wrap-around causes undersized heap allocation (CWE-190 -> CWE-122)
    uint16_t alloc_size = (uint16_t)(count * 4);
    char *buf = (char *)malloc(alloc_size + 1);
    if (!buf) return;

    size_t copy_len = strlen(data);
    if (copy_len > count) copy_len = count;
    memcpy(buf, data, copy_len);
    buf[copy_len] = '\0';

    printf("PACKET_OK: count=%u data=%s\n", count, buf);
    free(buf);
}

int main(void) {
    char line[2048];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    line[strcspn(line, "\r\n")] = '\0';

    char *colon = strchr(line, ':');
    if (!colon) return 1;
    *colon = '\0';

    uint32_t count = (uint32_t)strtoul(line, NULL, 10);
    handle_packet(count, colon + 1);
    return 0;
}
