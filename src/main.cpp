#include <elf/elf.h>
<<<<<<< HEAD

#include <iostream>
#include <vector>

int main(int argc, char** argv) {
    const char* path = (argc > 1) ? argv[1] : "test";

    ElfManager manager;
    if (!manager.load(path)) {
=======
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
>>>>>>> 69ae66cc01fae6959d0c81bfdea23f50f31f20f9
        std::cerr << "Failed to open file!" << std::endl;
        return 1;
    }

<<<<<<< HEAD
    const std::vector<SyscallSite> sites = manager.find_syscall_sites();

    for (const SyscallSite& s : sites) {
        std::cout << "syscall: 0x" << std::hex << s.va
                  << "  nr=" << std::dec << s.number
                  << "  " << s.name;

        if (!s.function.empty())
            std::cout << "  @" << s.function;

        std::cout << '\n';
    }

    if (sites.empty())
        std::cerr << "no syscall instructions found\n";

=======
    print_syscalls(manager);

    manager.change_syscall(1, 60);

    std::cout << "---\n";
    print_syscalls(manager);

>>>>>>> 69ae66cc01fae6959d0c81bfdea23f50f31f20f9
    return 0;
}