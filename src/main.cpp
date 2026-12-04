#include <elf/elf.h>
#include <iostream>

static void print_syscalls(const ElfManager& manager) {
    for (const SyscallInfo& sc : manager.find_syscalls()) {
        std::cout << "syscall ";
        if (sc.imm_size) {
            std::cout << std::dec << sc.number;
        } else {
            std::cout << '?';
        }
        std::cout << " at 0x" << std::hex << sc.address << '\n';
    }
}

int main() {
    ElfManager manager;

    if (!manager.load("test")) {
        std::cerr << "Failed to open file!" << std::endl;
        return 1;
    }

    print_syscalls(manager);

    manager.change_syscall(1, 60);

    std::cout << "---\n";
    print_syscalls(manager);

    return 0;
}