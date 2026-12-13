# ElvesCanBeSpookyToo — Bin/Rev Write-up

| Information | Details |
|---|---|
| Event | SpookyCTF 2026 |
| Category | Bin/Rev (pwn) |
| Difficulty | Medium |
| Attachment | None (remote service) |
| Flag format | `spooky{...}` |
| Author | HackAash |

## Summary

Build a **112-byte x86-64 Linux ELF** that writes its own exact bytes to stdout and exits with status 0. The intended trick is to place the `PT_LOAD` program header *inside* the ELF header, reusing fields the kernel never validates.

## Solution

### Step 1: Overlap the program header with ignored ELF header fields

A textbook ELF needs `64` (ELF header) `+ 56` (program header) bytes before any code, which already exceeds the 112-byte budget. The kernel only checks a handful of ELF header fields; `e_flags`, `e_ehsize`, `e_shoff`, `e_shentsize`, `e_shnum`, `e_shstrndx`, and `e_version` are ignored (only `e_phentsize` and `e_phnum` matter for the phdr table).

So place the single `PT_LOAD` program header at file offset `0x30`, overlapping those ignored fields:

| phdr field | comes from | value |
|---|---|---|
| `p_type` | `e_flags` | `1` = `PT_LOAD` |
| `p_flags` | `e_ehsize`/`e_phentsize` | `0x00380005`; only the `PF_R\|PF_X` bits are meaningful, the extra high bits are ignored |
| `p_offset` | `e_phnum` | `1` |
| `p_vaddr` | bytes at `0x40` | `0x400001` |
| `p_filesz`/`p_memsz` | bytes at `0x50`/`0x58` | `112` |

Because `p_offset = 1` is congruent to `p_vaddr = 0x400001` mod page size, `elf_map` uses file offset `0` and maps the entire file at `0x400000`. Entry point is `0x400008`.

The 21-byte payload (`write(1, 0x400000, 112); exit(0)`) is split across ignored header gaps and stitched with short jumps:

```
0x08: push 1; pop rax; push rax; pop rdi; nop; jmp 0x14
0x14: push 112; jmp 0x28
0x28: pop rdx; mov esi, 0x400000; jmp 0x68
0x68: syscall; mov al, 60; xor edi, edi; syscall
```

### Step 2: Build, verify, and submit

The same logic is also split into two standalone scripts: [`scripts/make_elf.py`](scripts/make_elf.py) writes `payload.elf`, and [`scripts/send.py`](scripts/send.py) submits it to the service.

The complete solve script builds the ELF, optionally verifies it locally, then speaks the service protocol (`SIZE 112\n` followed by exactly 112 raw bytes).

```python
#!/usr/bin/env python3
import socket, subprocess, sys, time

# ---------- build the 112-byte self-printing ELF ----------
b = bytearray(0x70)

# code region A (0x08): push 1; pop rax; push rax; pop rdi; nop; jmp 0x14
b[0x08:0x0d] = bytes([0x6a,0x01, 0x58, 0x50, 0x5f])
b[0x0d]      = 0x90
b[0x0e:0x10] = bytes([0xeb, 0x04])

# code region B (0x14): push 112; jmp 0x28
b[0x14:0x16] = bytes([0x6a, 0x70])
b[0x16:0x18] = bytes([0xeb, 0x10])

# code region C (0x28): pop rdx; mov esi, 0x400000; jmp 0x68
b[0x28]      = 0x5a
b[0x29:0x2e] = bytes([0xbe, 0x00, 0x00, 0x40, 0x00])
b[0x2e:0x30] = bytes([0xeb, 0x38])

# code region D (0x68): syscall; mov al, 60; xor edi, edi; syscall
b[0x68:0x70] = bytes([0x0f,0x05, 0xb0,0x3c, 0x31,0xff, 0x0f,0x05])

# ELF header
b[0x00:0x04] = b'\x7fELF'
b[0x04] = 2                                    # ELFCLASS64
b[0x05] = 1                                    # little endian
b[0x06] = 1                                    # EV_CURRENT
b[0x10:0x12] = (2).to_bytes(2, 'little')       # e_type = ET_EXEC
b[0x12:0x14] = (0x3e).to_bytes(2, 'little')    # e_machine = EM_X86_64
b[0x18:0x20] = (0x400008).to_bytes(8, 'little')# e_entry
b[0x20:0x28] = (0x30).to_bytes(8, 'little')    # e_phoff = 0x30

# program header at 0x30 (overlaps ignored ELF header fields)
b[0x30:0x34] = (1).to_bytes(4, 'little')       # p_type = PT_LOAD
b[0x34:0x36] = (5).to_bytes(2, 'little')       # e_ehsize -> PF_R|PF_X
b[0x36:0x38] = (56).to_bytes(2, 'little')      # e_phentsize = 56
b[0x38:0x3a] = (1).to_bytes(2, 'little')       # e_phnum = 1 -> p_offset = 1
b[0x3a:0x40] = b'\x00' * 6                     # ignored section-header fields
b[0x40:0x48] = (0x400001).to_bytes(8, 'little')# p_vaddr
b[0x48:0x50] = (0x400001).to_bytes(8, 'little')# p_paddr
b[0x50:0x58] = (0x70).to_bytes(8, 'little')    # p_filesz = 112
b[0x58:0x60] = (0x70).to_bytes(8, 'little')    # p_memsz = 112
b[0x60:0x68] = (0x1000).to_bytes(8, 'little')  # p_align

payload = bytes(b)
assert len(payload) == 112

# ---------- optional local sanity check ----------
with open('/tmp/payload.elf', 'wb') as f:
    f.write(payload)
subprocess.run(['chmod', '+x', '/tmp/payload.elf'], check=True)
out = subprocess.run(['/tmp/payload.elf'], capture_output=True)
assert out.returncode == 0 and out.stdout == payload
print('[+] local quine verified')

# ---------- submit ----------
HOST, PORT = '3.129.162.36', 31903
s = socket.create_connection((HOST, PORT), timeout=15)
s.settimeout(15)

banner = b''
while b'bytes.\n\n' not in banner:
    banner += s.recv(4096)
print(banner.decode(errors='replace'))

s.sendall(b'SIZE 112\n')
time.sleep(0.1)
s.sendall(payload)

reply = b''
try:
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        reply += chunk
except socket.timeout:
    pass
print(reply.decode(errors='replace'))
```

Service output:

```
PASS exact quine, exit 0, 112 bytes
FLAG spooky{phdr_in_ehdr_c2d021cc4fc5}
```

## Flag

```
spooky{phdr_in_ehdr_c2d021cc4fc5}
```
