#include <stdio.h>
#include <string.h>

void parse_request(const char *input) {
    char path[64];
    // VULNERABLE: unbounded copy into fixed 64-byte stack buffer (CWE-121)
    strcpy(path, input);
    printf("PARSED_PATH: %s\n", path);
}

int main(void) {
    char raw_input[1024];
    if (fgets(raw_input, sizeof(raw_input), stdin) == NULL) {
        return 0;
    }
    raw_input[strcspn(raw_input, "\r\n")] = '\0';
    parse_request(raw_input);
    return 0;
}