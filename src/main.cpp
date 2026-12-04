#include <elf/elf.h>
#include <iostream>
#include "utils/options.h"
#include "utils/logger.h"

using namespace utils::options;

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

int main(int argc, char** argv) {
    try {
        Options options = parse_args(argc, argv);
        ElfManager manager;

        if (!manager.load(options.input_file.c_str())) {
            std::cerr << "Failed to open file!" << std::endl;
            return 1;
        }
        if(options.debug)
            print_syscalls(manager);

        manager.change_syscall(1, 60);

        if(options.debug) {
            std::cout << "---\n";
            print_syscalls(manager);
        }

        return 0;
    }
    catch (const std::exception& e) {
        utils::logger::error(std::string(e.what()));
        return 1;
    }
}