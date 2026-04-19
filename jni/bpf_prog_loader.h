// Minimal user-space loader for BPF programs from a compiled .o.
//
// Why this exists:
//   The platform bpfloader that scans /system/etc/bpf/ on stock Android
//   (system/bpf/loader/Loader.cpp) only recognizes a small set of BPF
//   program-type section prefixes (kprobe/, kretprobe/, perf_event/,
//   skfilter/, tracepoint/, uprobe/, uretprobe/). It silently skips any
//   section whose prefix is not in that list, so `cgroupskb/egress/*`
//   programs never get loaded — only their maps are pinned (because map
//   creation does not need a program-type recognizer).
//
//   The mainline NetBpfLoad from the Connectivity module has the full
//   modern section-type table (including cgroupskb/, sockops/, schedcls/,
//   ...) but it only scans /apex/com.android.tethering/etc/bpf/* which is
//   owned by the signed Tethering APEX — we cannot drop our .o there.
//
//   So on stock Pixel + AOSP 15 the only way to actually load a
//   cgroup_skb program from a custom .o is to parse the ELF in user
//   space, apply map-FD relocations against the maps already pinned by
//   the platform bpfloader, and call BPF_PROG_LOAD ourselves. That's
//   what this header does.
//
// Assumptions:
//   - The .o is compiled for BPF ELF64 little-endian, which is what
//     `clang --target=bpf` emits.
//   - The maps referenced by the program have already been pinned under
//     /sys/fs/bpf/ by the platform bpfloader (so we can open their FDs
//     by pinned path).
//   - The relocations in the .o are BPF_PSEUDO_MAP_FD relocations, i.e.
//     each points at a `lddw` instruction that should be patched with a
//     map FD.  This is what the AOSP `DEFINE_BPF_MAP` macros produce.

#pragma once

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "bpf_util.h"

namespace bpfutil {

// Full BPF_PROG_LOAD with a verifier log buffer. `log_buf` may be NULL
// if the caller does not care about diagnostics.
inline int bpf_prog_load(enum bpf_prog_type type,
                         enum bpf_attach_type expected_attach_type,
                         const struct bpf_insn* insns, __u32 insn_cnt,
                         const char* license,
                         char* log_buf, size_t log_buf_sz) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.prog_type             = (__u32)type;
    attr.expected_attach_type  = (__u32)expected_attach_type;
    attr.insns                 = ptr_to_u64(insns);
    attr.insn_cnt              = insn_cnt;
    attr.license               = ptr_to_u64(license);
    if (log_buf && log_buf_sz) {
        attr.log_level = 1;
        attr.log_buf   = ptr_to_u64(log_buf);
        attr.log_size  = (__u32)log_buf_sz;
    }
    return (int)syscall(__NR_bpf, BPF_PROG_LOAD, &attr,
                        offsetofend(union bpf_attr, expected_attach_type));
}

// Read an entire file into a vector<char>. Returns true on success.
inline bool slurp_file(const char* path, std::vector<char>& out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        std::fprintf(stderr, "open %s: %s\n", path, strerror(errno));
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) < 0) {
        std::fprintf(stderr, "fstat %s: %s\n", path, strerror(errno));
        close(fd);
        return false;
    }
    out.resize((size_t)st.st_size);
    ssize_t n = read(fd, out.data(), out.size());
    close(fd);
    if (n != (ssize_t)out.size()) {
        std::fprintf(stderr, "short read on %s (%zd of %zu)\n",
                     path, n, out.size());
        return false;
    }
    return true;
}

// Parse `elf_path`, extract the program in section `section_name`,
// apply BPF_PSEUDO_MAP_FD relocations by looking each relocation's
// symbol name up in `pinned_map_fds`, then call BPF_PROG_LOAD.
//
// Returns the resulting prog FD on success, or -1 on failure (with
// diagnostic — including any verifier log — already printed to stderr).
inline int load_bpf_prog_from_elf(
    const char* elf_path,
    const char* section_name,
    enum bpf_prog_type prog_type,
    enum bpf_attach_type attach_type,
    const std::unordered_map<std::string, int>& pinned_map_fds)
{
    std::vector<char> buf;
    if (!slurp_file(elf_path, buf)) return -1;
    if (buf.size() < sizeof(Elf64_Ehdr)) {
        std::fprintf(stderr, "%s: too small to be ELF\n", elf_path);
        return -1;
    }

    auto* eh = reinterpret_cast<Elf64_Ehdr*>(buf.data());
    if (memcmp(eh->e_ident, "\x7f" "ELF", 4) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_ident[EI_DATA]  != ELFDATA2LSB) {
        std::fprintf(stderr, "%s: not ELF64-LE\n", elf_path);
        return -1;
    }

    if (eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > buf.size()) {
        std::fprintf(stderr, "%s: shdr table out of bounds\n", elf_path);
        return -1;
    }
    auto* shdr = reinterpret_cast<Elf64_Shdr*>(buf.data() + eh->e_shoff);
    size_t n   = eh->e_shnum;
    if (eh->e_shstrndx >= n) {
        std::fprintf(stderr, "%s: invalid e_shstrndx\n", elf_path);
        return -1;
    }
    const char* shstrtab = buf.data() + shdr[eh->e_shstrndx].sh_offset;
    auto sec_name = [&](size_t i) -> const char* {
        return shstrtab + shdr[i].sh_name;
    };

    // Locate the program section, its relocation partner (.rel<section>),
    // and the symbol table.
    int prog_idx = -1, rel_idx = -1, symtab_idx = -1;
    const std::string rel_name = std::string(".rel") + section_name;
    for (size_t i = 0; i < n; ++i) {
        const char* nm = sec_name(i);
        if (shdr[i].sh_type == SHT_PROGBITS && !strcmp(nm, section_name))
            prog_idx = (int)i;
        else if (shdr[i].sh_type == SHT_REL && rel_name == nm)
            rel_idx = (int)i;
        else if (shdr[i].sh_type == SHT_SYMTAB)
            symtab_idx = (int)i;
    }
    if (prog_idx < 0) {
        std::fprintf(stderr, "%s: program section '%s' not found\n",
                     elf_path, section_name);
        return -1;
    }
    if (symtab_idx < 0) {
        std::fprintf(stderr, "%s: no .symtab\n", elf_path);
        return -1;
    }

    size_t strtab_idx = shdr[symtab_idx].sh_link;
    if (strtab_idx >= n) {
        std::fprintf(stderr, "%s: bad symtab->strtab link\n", elf_path);
        return -1;
    }
    const char* strtab   = buf.data() + shdr[strtab_idx].sh_offset;
    auto* syms           = reinterpret_cast<Elf64_Sym*>(
                                buf.data() + shdr[symtab_idx].sh_offset);
    size_t nsyms         = shdr[symtab_idx].sh_size / sizeof(Elf64_Sym);

    // Copy the program bytecode into a writable buffer we can patch.
    size_t prog_bytes = shdr[prog_idx].sh_size;
    if (prog_bytes == 0 || (prog_bytes % sizeof(struct bpf_insn)) != 0) {
        std::fprintf(stderr, "%s: program section size %zu is not a "
                             "multiple of sizeof(bpf_insn)=%zu\n",
                     elf_path, prog_bytes, sizeof(struct bpf_insn));
        return -1;
    }
    std::vector<struct bpf_insn> insns(prog_bytes / sizeof(struct bpf_insn));
    memcpy(insns.data(), buf.data() + shdr[prog_idx].sh_offset, prog_bytes);

    // Apply map-FD relocations. Each one targets a single `lddw`
    // instruction; we rewrite its src_reg to BPF_PSEUDO_MAP_FD (=1)
    // and its immediate to the map's FD. The upper 32 bits of the
    // logical 64-bit immediate (stored in insns[ins_idx+1].imm) stay 0.
    static constexpr uint8_t kBpfPseudoMapFd = 1;
    if (rel_idx >= 0) {
        auto* rels = reinterpret_cast<Elf64_Rel*>(
                         buf.data() + shdr[rel_idx].sh_offset);
        size_t nrel = shdr[rel_idx].sh_size / sizeof(Elf64_Rel);
        for (size_t i = 0; i < nrel; ++i) {
            uint64_t off = rels[i].r_offset;
            uint32_t sym = (uint32_t)ELF64_R_SYM(rels[i].r_info);
            if (sym >= nsyms) {
                std::fprintf(stderr, "relocation #%zu: bad sym idx %u\n",
                             i, sym);
                return -1;
            }
            const char* sname = strtab + syms[sym].st_name;
            auto it = pinned_map_fds.find(sname);
            if (it == pinned_map_fds.end()) {
                std::fprintf(stderr,
                             "relocation #%zu: unresolved map symbol '%s'\n"
                             "  (expected one of the pinned map symbols "
                             "passed to load_bpf_prog_from_elf)\n",
                             i, sname);
                return -1;
            }
            if (off + sizeof(struct bpf_insn) > prog_bytes) {
                std::fprintf(stderr,
                             "relocation #%zu: offset 0x%llx out of range\n",
                             i, (unsigned long long)off);
                return -1;
            }
            size_t ins_idx = off / sizeof(struct bpf_insn);
            insns[ins_idx].src_reg = kBpfPseudoMapFd;
            insns[ins_idx].imm     = it->second;
        }
    }

    // License string from the ELF, fall back to "GPL".
    const char* license = "GPL";
    for (size_t i = 0; i < n; ++i) {
        if (shdr[i].sh_type == SHT_PROGBITS && !strcmp(sec_name(i), "license")) {
            license = buf.data() + shdr[i].sh_offset;
            break;
        }
    }

    static char log_buf[1 << 20];
    log_buf[0] = 0;
    int prog_fd = bpf_prog_load(prog_type, attach_type,
                                insns.data(), (__u32)insns.size(),
                                license,
                                log_buf, sizeof(log_buf));
    if (prog_fd < 0) {
        std::fprintf(stderr,
                     "BPF_PROG_LOAD(%s::%s) failed: %s (errno=%d)\n",
                     elf_path, section_name, strerror(errno), errno);
        if (log_buf[0]) {
            std::fprintf(stderr, "---- verifier log (begin) ----\n%s\n"
                                 "---- verifier log (end)   ----\n",
                         log_buf);
        }
    }
    return prog_fd;
}

}  // namespace bpfutil
