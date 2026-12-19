#!/usr/bin/env python3
"""Emulate the chainboot hand-off on an RTL8380 with Unicorn.

Reproduces the state chainboot --go leaves behind on the stock kernel: 128 MiB of
garbage RAM, the stub/header/list/payload pages scattered at random physical pages
(same rules as chainboot.c), the 4-word trampoline patched over sys_uselib. Starts
the CPU at sys_uselib with a0 = KSEG1(header), like syscall(4086, hdr) does, and runs
the real stub, the real rt-loader and as much of the real kernel as boots without
interrupts. UART0 output is printed; SoC registers the code touches are logged.

usage: emu.py <stub.bin> <initramfs uImage> [--seed N] [--seconds S]
"""
import ctypes, random, struct, sys, time
import unicorn
from unicorn import *
from unicorn.mips_const import *

PG = 4096
RAM = 128 << 20
DEST = 0x00100000
NIC_AREA = 0x07E00000
SYS_USELIB = 0x80073980

args = sys.argv[1:]
seed = int(args[args.index("--seed") + 1]) if "--seed" in args else 1
secs = int(args[args.index("--seconds") + 1]) if "--seconds" in args else 120
stub = open(args[0], "rb").read()
img = open(args[1], "rb").read()
magic, _, _, size, load, ep = struct.unpack(">IIIIII", img[:24])
assert magic == 0x27051956 and img[31] == 0 and load == ep == 0x80100000, "bad uImage"
payload = img[64:64 + size]
rnd = random.Random(seed)

# ---- RAM: one host buffer, visible at phys 0 and at KSEG0/KSEG1 --------------------
ram = (ctypes.c_ubyte * RAM)()
ctypes.memmove(ram, rnd.randbytes(RAM), RAM)          # stock kernel's leftovers
mv = memoryview(ram).cast("B")

def pw(phys, data):
    mv[phys:phys + len(data)] = data

# ---- layout, as chainboot.c builds it ---------------------------------------------
n = (size + PG - 1) // PG
nlist = (n + 1023) // 1024
need = n + 2 + nlist
dest_end = DEST + n * PG
cands = [p for p in range(0, RAM, PG)
         if not (p < DEST or p < dest_end + 0x10000 or p >= NIC_AREA)]
pa = rnd.sample(cands, need)
pw(pa[0], stub.ljust(PG, b"\0"))
hdr = [n, nlist] + pa[2:2 + nlist]
pw(pa[1], struct.pack(">%dI" % len(hdr), *hdr).ljust(PG, b"\0"))
for l in range(nlist):
    ent = pa[2 + nlist + l * 1024: 2 + nlist + min(n, (l + 1) * 1024)]
    pw(pa[2 + l], struct.pack(">%dI" % len(ent), *ent).ljust(PG, b"\0"))
for i in range(n):
    pw(pa[2 + nlist + i], payload[i * PG:(i + 1) * PG].ljust(PG, b"\0"))
target = 0xA0000000 | pa[0]
jump = [0x3C1A0000 | (target >> 16), 0x375A0000 | (target & 0xFFFF), 0x03400008, 0]
pw(SYS_USELIB & 0x1FFFFFFF, struct.pack(">4I", *jump))
print(f"payload {size} B = {n} pages, {nlist} list(s); stub@{pa[0]:#x} hdr@{pa[1]:#x} "
      f"dest {DEST:#x}-{dest_end:#x}")

uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
uc.ctl_set_cpu_model(UC_CPU_MIPS32_24KC)  # nearest to the 4KEc-R2 core
for base in (0x0, 0x80000000, 0xA0000000):
    uc.mem_map_ptr(base, RAM, UC_PROT_ALL, ctypes.addressof(ram))

# ---- SoC registers ----------------------------------------------------------------
uart = bytearray()
log = []
state = {"phase": "stub"}

def soc_read(uc_, off, sz, base):
    a = base + off
    v = 0
    if a & 0x0FFFFFFF == 0x08002014 & 0x0FFFFFFF or a == 0xB8002014:
        v = 0x60000000 if sz == 4 else 0x60                      # LSR: THRE|TEMT
    elif (a & 0x1FFFFFFF) == 0x18001004:
        v = 0x20320000                                           # DRAM cfg: 128 MiB
    elif (a & 0x1FFFFFFF) == 0x1B0000D4:
        v = 0x83806800                                           # RTL8380M
    elif (a & 0x1FFFFFFF) == 0x1B0000D8:
        v = 0x00030000
    log.append((state["phase"], "R", a, sz, v))
    return v

def soc_write(uc_, off, sz, val, base):
    a = base + off
    if (a & 0x1FFFFF00) == 0x18002000 and (a & 0xFF) < 4:      # THR
        ch = (val >> 24) if sz == 4 else val & 0xFF
        uart.append(ch)
        sys.stdout.write(chr(ch)); sys.stdout.flush()
        return
    log.append((state["phase"], "W", a, sz, val))

for phys, length in ((0x18000000, 0x10000), (0x1B000000, 0x10000)):
    for seg in (0x0, 0xA0000000):
        b = seg | phys
        uc.mmio_map(b, length, soc_read, b, soc_write, b)
uc.mem_map(0x14000000, 32 << 20, UC_PROT_READ)                 # SPI-NOR window (blank)
uc.mem_map(0xB4000000, 32 << 20, UC_PROT_READ)

# ---- checks -----------------------------------------------------------------------
bad_writes = []

def on_write(uc_, access, addr, sz, val, _):
    if state["phase"] != "stub":
        return
    p = addr & 0x1FFFFFFF
    if not (DEST <= p < dest_end) and p < RAM:
        bad_writes.append((uc_.reg_read(UC_MIPS_REG_PC), addr, sz))

h_write = uc.hook_add(UC_HOOK_MEM_WRITE, on_write)

def at_entry(uc_, addr, sz, _):
    if state["phase"] != "stub":
        return
    state["phase"] = "rt-loader"
    got = bytes(mv[DEST:DEST + size])
    ok = got == payload
    a = [uc_.reg_read(r) for r in (UC_MIPS_REG_A0, UC_MIPS_REG_A1, UC_MIPS_REG_A2, UC_MIPS_REG_A3)]
    st = uc_.reg_read(UC_MIPS_REG_CP0_STATUS)
    print(f"\n[stub] reached 0x80100000: copy {'OK' if ok else 'MISMATCH'}, "
          f"a0-a3={[hex(x) for x in a]}, Status={st:#x}, "
          f"stray writes={len(bad_writes)}")
    if not ok:
        i = next(i for i in range(size) if got[i] != payload[i])
        print(f"[stub] first mismatch at payload offset {i:#x}")
        uc_.emu_stop()



if "--trace" in args:
    from capstone import Cs, CS_ARCH_MIPS, CS_MODE_MIPS32, CS_MODE_BIG_ENDIAN
    cs = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN)
    import collections
    ring = collections.deque(maxlen=int(args[args.index("--trace") + 1]))
    def trace(uc_, addr, sz, _):
        if state["phase"] == "stub":
            return
        ring.append((addr, bytes(uc_.mem_read(addr, sz)), uc_.reg_read(UC_MIPS_REG_RA), uc_.reg_read(UC_MIPS_REG_SP), uc_.reg_read(UC_MIPS_REG_T9), uc_.reg_read(UC_MIPS_REG_V0)))
    def dump_trace():
        for addr, code, ra, sp, t9, v0 in ring:
            for i in cs.disasm(code, addr):
                print(f"  {addr:08x} {i.mnemonic:6} {i.op_str:28} ra={ra:x} sp={sp:x} t9={t9:x} v0={v0:x}")
    uc.hook_add(UC_HOOK_CODE, trace)

def on_unmapped(uc_, access, addr, sz, val, _):
    print(f"\n[emu] unmapped {'W' if access in (UC_MEM_WRITE_UNMAPPED,) else 'R/X'} "
          f"{addr:#x} size {sz} at pc {uc_.reg_read(UC_MIPS_REG_PC):#x} ({state['phase']})")
    return False

uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)

def on_intr(uc_, intno, _):
    pc = uc_.reg_read(UC_MIPS_REG_PC)
    cause = uc_.reg_read(UC_MIPS_REG_CP0_CAUSE)
    print(f"\n[emu] exception {intno} cause={cause:#x} at pc {pc:#x} ({state['phase']})")
    uc_.emu_stop()

uc.hook_add(UC_HOOK_INTR, on_intr)

# The kernel decompressor's entry: whatever rt-loader jumps to after its banner.
def on_kernel(uc_, addr, sz, _):
    if state["phase"] == "rt-loader" and b"Booting kernel" in uart:
        state["phase"] = "kernel"

uc.hook_add(UC_HOOK_BLOCK, on_kernel, None, 0x80000000, 0x800FFFFF) if "--kernel-hook" in args else None

if "--watch" in args:
    lo, hi = (int(x, 16) for x in args[args.index("--watch") + 1].split("-"))
    def watch(uc_, addr, sz, _):
        print(f"  @{addr:08x} a0={uc_.reg_read(UC_MIPS_REG_A0):x} a1={uc_.reg_read(UC_MIPS_REG_A1):x} v0={uc_.reg_read(UC_MIPS_REG_V0):x} v1={uc_.reg_read(UC_MIPS_REG_V1):x} ra={uc_.reg_read(UC_MIPS_REG_RA):x}")
    uc.hook_add(UC_HOOK_CODE, watch, None, lo, hi)

# ---- go: CPU as the stock kernel leaves it inside a syscall ------------------------
uc.reg_write(UC_MIPS_REG_CP0_STATUS, 0x1000FF01)
uc.reg_write(UC_MIPS_REG_A0, 0xA0000000 | pa[1])
uc.reg_write(UC_MIPS_REG_SP, 0x8F000000 - 0x100)
t0 = time.time()
try:
    uc.emu_start(SYS_USELIB, 0x80100000, timeout=30 * 1000000)
    at_entry(uc, 0x80100000, 4, None)
    uc.hook_del(h_write)
    if state["phase"] == "rt-loader":
        uc.emu_start(0x80100000, 0xFFFFFFFF, timeout=secs * 1000000)
except UcError as e:
    print(f"\n[emu] stopped: {e} at pc {uc.reg_read(UC_MIPS_REG_PC):#x}")
print("[emu] regs:", " ".join(f"{n}={uc.reg_read(globals()['UC_MIPS_REG_' + n.upper()]):x}" for n in ("a0","a1","a2","a3","s1","s2","t3","t9","ra","sp","gp")))
print(f"\n[emu] {time.time() - t0:.1f}s, phase={state['phase']}, "
      f"pc={uc.reg_read(UC_MIPS_REG_PC):#x}")
if "--trace" in args:
    dump_trace()
if bad_writes:
    print("[stub] stray writes (pc, addr, size):", [tuple(map(hex, w)) for w in bad_writes[:10]])
stub_io = [(rw, hex(a), sz, hex(v)) for ph, rw, a, sz, v in log if ph == "stub"]
print("[stub] SoC accesses:", stub_io)
if "--log" in args:
    for e in log:
        if e[0] != "stub":
            print(e[0], e[1], hex(e[2]), e[3], hex(e[4]))
