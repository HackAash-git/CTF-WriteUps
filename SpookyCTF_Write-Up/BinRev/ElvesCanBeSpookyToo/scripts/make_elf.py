#!/usr/bin/env python3
# Build a <=112 byte x86-64 ELF that prints its own bytes and exits 0.
#
# Idea: place the PT_LOAD program header at file offset 0x30, overlapping
# ELF-header fields the kernel ignores (e_flags, e_ehsize, e_phentsize,
# e_phnum, e_shentsize, e_shnum, e_shstrndx).  p_offset=1 and p_vaddr=0x400001
# (congruent mod page size) so the whole file maps at 0x400000.
#
# Code is split across ignored header fields and stitched with short jumps:
#   0x08-0x0f : push 1; pop rax; push rax; pop rdi; nop; jmp 0x14
#   0x14-0x17 : push 112; jmp 0x28
#   0x28-0x2f : pop rdx; mov esi,0x400000; jmp 0x68
#   0x68-0x6f : syscall; mov al,60; xor edi,edi; syscall

buf = bytearray(0x70)

# --- code region A (0x08) ---
buf[0x08:0x0d] = bytes([0x6a,0x01, 0x58, 0x50, 0x5f])  # push 1; pop rax; push rax; pop rdi
buf[0x0d] = 0x90                                        # nop
buf[0x0e:0x10] = bytes([0xeb, 0x04])                    # jmp 0x14

# --- code region B (0x14) ---
buf[0x14:0x16] = bytes([0x6a, 0x70])                    # push 112
buf[0x16:0x18] = bytes([0xeb, 0x10])                    # jmp 0x28

# --- code region C (0x28) ---
buf[0x28] = 0x5a                                        # pop rdx
buf[0x29:0x2e] = bytes([0xbe, 0x00, 0x00, 0x40, 0x00])  # mov esi, 0x400000
buf[0x2e:0x30] = bytes([0xeb, 0x38])                    # jmp 0x68

# --- code region D (0x68) ---
buf[0x68:0x70] = bytes([0x0f,0x05, 0xb0,0x3c, 0x31,0xff, 0x0f,0x05])

# --- ELF header fields (some overwritten by phdr overlap on purpose) ---
buf[0x00:0x04] = b'\x7fELF'
buf[0x04] = 2          # ELFCLASS64
buf[0x05] = 1          # ELFDATA2LSB
buf[0x06] = 1          # EV_CURRENT
buf[0x07] = 0          # ELFOSABI_NONE

buf[0x10:0x12] = (2).to_bytes(2,'little')       # e_type = ET_EXEC
buf[0x12:0x14] = (0x3e).to_bytes(2,'little')    # e_machine = EM_X86_64
# NOTE: 0x14-0x17 holds code, so e_version is the code bytes; kernel ignores it.

buf[0x18:0x20] = (0x400008).to_bytes(8,'little') # e_entry
buf[0x20:0x28] = (0x30).to_bytes(8,'little')     # e_phoff = 0x30

# phdr at 0x30 (also ELF header tail fields):
buf[0x30:0x34] = (1).to_bytes(4,'little')        # p_type = PT_LOAD (e_flags)
buf[0x34:0x36] = (5).to_bytes(2,'little')        # e_ehsize = 5 -> p_flags PF_R|PF_X
buf[0x36:0x38] = (56).to_bytes(2,'little')       # e_phentsize = 56
buf[0x38:0x3a] = (1).to_bytes(2,'little')        # e_phnum = 1 -> p_offset low = 1
buf[0x3a:0x40] = b'\x00'*6                        # e_shentsize/e_shnum/e_shstrndx = 0

buf[0x40:0x48] = (0x400001).to_bytes(8,'little') # p_vaddr
buf[0x48:0x50] = (0x400001).to_bytes(8,'little') # p_paddr (ignored)
buf[0x50:0x58] = (0x70).to_bytes(8,'little')     # p_filesz = 112
buf[0x58:0x60] = (0x70).to_bytes(8,'little')     # p_memsz = 112
buf[0x60:0x68] = (0x1000).to_bytes(8,'little')   # p_align

assert len(buf) == 112, len(buf)

with open('payload.elf','wb') as f:
    f.write(buf)
print('wrote payload.elf (%d bytes)' % len(buf))
