#include "elf/elf.h"

#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <Zydis/Zydis.h>

ElfManager::~ElfManager() {
    if (elf_data) {
        msync(elf_data, file_size, MS_SYNC);
        munmap(elf_data, file_size);
    }
    if (m_fd >= 0) {
        close(m_fd);
    }
}

bool ElfManager::load(const char* path) {
    m_fd = open(path, O_RDWR);
    if (m_fd < 0) {
        perror("open");
        return false;
    }

    struct stat st;
    if (fstat(m_fd, &st) < 0) {
        perror("fstat");
        return false;
    }
    file_size = static_cast<size_t>(st.st_size);

    if (file_size < sizeof(Elf64_Ehdr)) {
        fprintf(stderr, "File is not ELF!\n");
        return false;
    }

    void* map = mmap(nullptr, file_size, PROT_READ | PROT_WRITE, MAP_SHARED, m_fd, 0);
    if (map == MAP_FAILED) {
        perror("mmap");
        return false;
    }
    elf_data = static_cast<uint8_t*>(map);

    const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(elf_data);
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr->e_machine != EM_X86_64) {
        fprintf(stderr, "File is not an x86-64 ELF!\n");
        return false;
    }

    return true;
}

static bool is_rax(ZydisRegister reg) {
    return ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg) == ZYDIS_REGISTER_RAX;
}

static bool writes_rax(const ZydisDecodedInstruction& inst, const ZydisDecodedOperand* ops) {
    for (uint8_t i = 0; i < inst.operand_count; i++) {
        if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            (ops[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) &&
            is_rax(ops[i].reg.value)) {
            return true;
        }
    }
    return false;
}

std::vector<SyscallInfo> ElfManager::find_syscalls() const {
    if (!elf_data) {
        return {};
    }

    const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(elf_data);
    if (ehdr->e_phoff > file_size ||
        ehdr->e_phnum > (file_size - ehdr->e_phoff) / sizeof(Elf64_Phdr)) {
        return {};
    }
    const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(elf_data + ehdr->e_phoff);

    ZydisDecoder decoder;
    ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

    std::vector<SyscallInfo> result;

    for (uint16_t i = 0; i < ehdr->e_phnum; i++) {
        const Elf64_Phdr& ph = phdrs[i];
        if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X)) {
            continue;
        }
        if (ph.p_offset > file_size || ph.p_filesz > file_size - ph.p_offset) {
            continue;
        }

        SyscallInfo pending{};
        uint64_t cursor = 0;

        while (cursor < ph.p_filesz) {
            const uint64_t file_off = ph.p_offset + cursor;
            ZydisDecodedInstruction inst;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];

            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, elf_data + file_off,
                                                     ph.p_filesz - cursor, &inst, ops))) {
                pending.imm_size = 0;
                cursor++;
                continue;
            }

            if (inst.mnemonic == ZYDIS_MNEMONIC_SYSCALL) {
                pending.address = ph.p_vaddr + cursor;
                result.push_back(pending);
                pending.imm_size = 0;
            } else if (inst.mnemonic == ZYDIS_MNEMONIC_MOV &&
                       ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && is_rax(ops[0].reg.value) &&
                       ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                       inst.raw.imm[0].size != 0) {
                pending.number = ops[1].imm.value.u;
                pending.imm_offset = file_off + inst.raw.imm[0].offset;
                pending.imm_size = inst.raw.imm[0].size / 8;
            } else if (writes_rax(inst, ops) ||
                       inst.meta.category == ZYDIS_CATEGORY_CALL ||
                       inst.meta.category == ZYDIS_CATEGORY_RET ||
                       inst.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
                pending.imm_size = 0;
            }

            cursor += inst.length;
        }
    }

    return result;
}

bool ElfManager::change_syscall(uint64_t old_num, uint64_t new_num) {
    bool changed = false;

    for (const SyscallInfo& sc : find_syscalls()) {
        if (sc.imm_size == 0 || sc.number != old_num) {
            continue;
        }

        if (sc.imm_size < 8 && new_num >= (1ULL << (sc.imm_size * 8 - 1))) {
            fprintf(stderr, "Syscall %" PRIu64 " does not fit at 0x%" PRIx64 "\n", new_num, sc.address);
            continue;
        }
        memcpy(elf_data + sc.imm_offset, &new_num, sc.imm_size);
        changed = true;
    }

    return changed;
}