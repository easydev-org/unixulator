/* hello.c - an ordinary Linux static ELF used to exercise the linuxulator.
 * The linuxulator runs it UNMODIFIED: its `write` and `exit` are trapped and
 * translated, the rest passthrough. See tests/run.sh. */
#include <unistd.h>
#include <string.h>
int main(void) {
    const char *msg = "hello from unmodified ELF\n";
    ssize_t n = write(1, msg, strlen(msg));
    (void)n;
    return 0;
}
