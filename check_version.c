
#include <stdio.h>
#include <gnu/libc-version.h>

int main() {
    printf("gnu_get_libc_version: %s\n", gnu_get_libc_version());
    printf("gnu_get_libc_release: %s\n", gnu_get_libc_release());
    
    // Also try to print the banner directly if possible (it's printed by executing libc, but we can't easily do that from C without exec)
    // But we can grep the libc file itself.
    return 0;
}
