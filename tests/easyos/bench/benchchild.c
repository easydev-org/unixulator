// benchchild.c — tiny static guest exec'd by bench for fork+execve cost.
void _start(void) {
    __asm__ volatile(
        "mov $60, %%rax\n\t"
        "xor %%rdi, %%rdi\n\t"
        "syscall\n\t"
        ::: "rax", "rdi", "rcx", "r11", "memory");
    for (;;) {}
}
