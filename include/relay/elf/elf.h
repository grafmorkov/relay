#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>
#include <elf.h>

struct SyscallInfo {
    uint64_t address;
    uint64_t number;
    uint64_t imm_offset;
    uint8_t imm_size;
};

class ElfManager {
public:
    ElfManager() = default;
    ~ElfManager();

    ElfManager(const ElfManager&) = delete;
    ElfManager& operator=(const ElfManager&) = delete;

    bool load(const char* path);
    std::vector<SyscallInfo> find_syscalls() const;
    bool change_syscall(uint64_t old_num, uint64_t new_num);

    uint8_t* elf_data = nullptr;
    size_t file_size = 0;

private:
    uint64_t get_runtime_address(const uint8_t* elf_data, uint64_t target_file_offset);

    int m_fd = -1;
};