#!/usr/bin/env python3
"""Run the SG2210MP's real stock bootloader (mtd0 dump) from the reset vector in Unicorn,
against a flash image laid out as after sysupgrade, and see whether it boots our kernel.

usage: uemu.py <flash.bin> [--seconds S] [--spin N] [--regs k=v,...]
SoC registers read 0 unless overridden; a PC that reads the same register more than
--spin times is reported as a poll loop (with the register) and emulation stops.
"""
import ctypes, collections, struct, sys, time
from unicorn import *
from unicorn.mips_const import *

args = sys.argv[1:]
flash = open(args[0], "rb").read()
assert len(flash) == 32 << 20
secs = int(args[args.index("--seconds") + 1]) if "--seconds" in args else 120
spin_max = int(args[args.index("--spin") + 1]) if "--spin" in args else 200000
RAM = 128 << 20

regs = {
    0x18002014: 0x60000000,     # UART0 LSR: THRE|TEMT, no RX data
    0x18001004: 0x20320000,     # DRAM config: 128 MiB
    0x1B0000D4: 0x83806800,     # model RTL8380M
    0x1B0000D8: 0x00030000,
}
if "--regs" in args:
    for kv in args[args.index("--regs") + 1].split(","):
        k, v = kv.split("=")
        regs[int(k, 16)] = int(v, 16)

# --force addr:and:or  -> reads of addr return (value & and) | or (self-clearing/ready bits)
clear = []
if "--force" in args:
    for spec in args[args.index("--force") + 1].split(","):
        a_, n_, o_ = spec.split(":")
        clear.append((int(a_, 16), int(n_, 16), int(o_, 16)))

uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
uc.ctl_set_cpu_model(UC_CPU_MIPS32_24KC)
ram = (ctypes.c_ubyte * RAM)()
uc.mem_map_ptr(0, RAM, UC_PROT_ALL, ctypes.addressof(ram))
fbuf = ctypes.create_string_buffer(flash, len(flash))
uc.mem_map_ptr(0x14000000, 32 << 20, UC_PROT_READ | UC_PROT_EXEC, ctypes.addressof(fbuf))
uc.mem_map_ptr(0x1FC00000, 4 << 20, UC_PROT_READ | UC_PROT_EXEC, ctypes.addressof(fbuf))
uc.mem_map(0x1F000000, 0x40000, UC_PROT_ALL)          # on-chip SRAM

uart = bytearray()
reads = collections.Counter()
seen = {}
writes = []
stop = {"why": None}

from capstone import Cs as _Cs, CS_ARCH_MIPS as _A, CS_MODE_MIPS32 as _M, CS_MODE_BIG_ENDIAN as _B
_dis = _Cs(_A, _M | _B)

def auto_force(uc_, pc, a):
    """Read the instructions after a poll load; force the tested bit so the loop exits."""
    ins = list(_dis.disasm(bytes(uc_.mem_read((pc & 0x1FFFFFFF) + 4, 32)), pc + 4))
    mask = None
    for i in ins:
        if i.mnemonic == "andi":
            mask = int(i.op_str.split(",")[-1], 0)
            continue
        if i.mnemonic == "and":
            r = i.op_str.split(",")[-1].strip().lstrip("$")
            regid = globals().get("UC_MIPS_REG_" + r.upper())
            if regid is not None:
                mask = uc_.reg_read(regid)
            continue
        if i.mnemonic in ("beqz", "bnez", "beq", "bne", "bltz", "bgez"):
            tgt = int(i.op_str.split(",")[-1], 0)
            loops = tgt <= pc                       # branch back = keep polling
            if i.mnemonic in ("bltz", "bgez"):
                m, want_set = 0x80000000, (i.mnemonic == "bltz") != loops
            elif mask is None:
                return None
            else:
                m, want_set = mask, (i.mnemonic in ("beqz", "beq")) == loops
            if want_set:
                clear.append((a, 0xFFFFFFFF, m)); return f"|{m:#x}"
            clear.append((a, ~m & 0xFFFFFFFF, 0)); return f"&~{m:#x}"
    return None

def rd(uc_, off, sz, base):
    a = base + off
    key = (uc_.reg_read(UC_MIPS_REG_PC), a)
    reads[key] += 1
    if reads[key] == spin_max:
        fix = auto_force(uc_, key[0], a & ~3)
        if fix:
            print(f"\n[uemu] poll at pc {key[0]:#x} on {a:#x}: forcing {fix}")
            reads[key] = 0
        else:
            stop["why"] = f"poll loop: pc {key[0]:#x} reads {a:#x} (value {regs.get(a & ~3, 0):#x})"
            uc_.emu_stop()
    if a == 0x18001208:
        return spi.csr | 0x08000000
    if a == 0x1800120C:
        reads[key] = 0
        return spi.r_dr()
    v = regs_fn[a]() if a in regs_fn else regs.get(a & ~3, 0)
    for m_a, m_and, m_or in clear:
        if m_a == (a & ~3):
            v = (v & m_and) | m_or
    if sz == 1:
        v = (v >> (8 * (3 - (a & 3)))) & 0xFF
    elif sz == 2:
        v = (v >> (8 * (2 - (a & 2)))) & 0xFFFF
    seen.setdefault(a, v)
    return v

def wr(uc_, off, sz, val, base):
    a = base + off
    if (a & ~0x3) == 0x18002000:
        ch = (val >> 24) if sz == 4 else val & 0xFF
        uart.append(ch)
        sys.stdout.write(chr(ch) if ch in (9, 10) or 32 <= ch < 127 else "")
        sys.stdout.flush()
        return
    if a == 0x18001208:
        spi.w_csr(val); return
    if a == 0x1800120C:
        spi.w_dr(val); return
    if sz == 4:
        regs.setdefault(a, val) if a not in regs else None
        if a not in (0x18002014, 0x18001004):
            regs[a] = val      # read-back of what was written (plain RAM-like registers)
    writes.append((uc_.reg_read(UC_MIPS_REG_PC), a, sz, val))

for base, size in ((0x18000000, 0x10000), (0x1B000000, 0x100000)):
    uc.mmio_map(base, size, rd, base, wr, base)

def unmapped(uc_, access, addr, sz, val, _):
    stop["why"] = f"unmapped access {addr:#x} (size {sz}) at pc {uc_.reg_read(UC_MIPS_REG_PC):#x}"
    return False

uc.hook_add(UC_HOOK_MEM_UNMAPPED, unmapped)

def intr(uc_, n, _):
    stop["why"] = (f"exception {n} at pc {uc_.reg_read(UC_MIPS_REG_PC):#x} "
                   f"cause {uc_.reg_read(UC_MIPS_REG_CP0_CAUSE):#x}")
    uc_.emu_stop()

uc.hook_add(UC_HOOK_INTR, intr)

marks = {}
def mark(name):
    def f(uc_, addr, sz, _):
        if name not in marks:
            marks[name] = time.time() - t0
            a = [uc_.reg_read(r) for r in (UC_MIPS_REG_A0, UC_MIPS_REG_A1, UC_MIPS_REG_A2, UC_MIPS_REG_A3)]
            print(f"\n[uemu] reached {name} at {addr:#x}, a0-a3 {[hex(x) for x in a]}")
            if name == "kernel-entry":
                uc_.emu_stop()
    return f



# Unicorn's CP0 Count doesn't advance and single-address code hooks misbehave, so the
# three `mfc0 rt, Count` sites in the flash copy become `jal` into tiny stubs that read a
# fake counter register (0xb8003ff0, +1e6 per read) instead.
fl = bytearray(flash)
def put(buf, off, words):
    buf[off:off + 4 * len(words)] = struct.pack(">%dI" % len(words), *words)
def jal(t):
    return 0x0C000000 | ((t >> 2) & 0x3FFFFFF)
LUI_K1, LW = 0x3C1BB800, lambda rt: 0x8C000000 | (27 << 21) | (rt << 16) | 0x3FF0
JR_RA = 0x03E00008
stubs = bytearray(0x1000)
put(stubs, 0x00, [LUI_K1, LW(2), JR_RA, 0x00028840])        # v0=cnt; delay: s1=v0<<1
put(stubs, 0x10, [LUI_K1, LW(2), JR_RA, 0x00021040])        # v0=cnt; delay: v0<<=1
put(stubs, 0x20, [LUI_K1, JR_RA, LW(16), 0])                # s0=cnt
put(fl, 0x3100, [jal(0x9F03F000)])
put(fl, 0x3130, [jal(0x9F03F010)])
put(fl, 0x83E0, [jal(0x8F000020)])
ctypes.memmove(fbuf, bytes(fl), len(fl))
uc.mem_write(0x1F03F000, bytes(stubs))
uc.mem_map(0x0F000000, 0x1000, UC_PROT_ALL)
uc.mem_write(0x0F000000, bytes(stubs))
count = {"v": 0}

class Spi:
    """RTL838x SPI flash controller: SFCSR 0x1208 (CS 31:30, LEN 29:28, RDY 27), SFDR 0x120c."""
    def __init__(self):
        self.csr = 0xC8000000; self.reset(); self.four = False; self.log = []
    def reset(self):
        self.buf = bytearray(); self.addr = None
    def cs0(self):
        return (self.csr >> 30) == 1
    def n(self):
        return ((self.csr >> 28) & 3) + 1
    def w_csr(self, v):
        was = self.cs0(); self.csr = v
        if was and not self.cs0():
            if self.buf: self.log.append((self.buf[0], self.addr))
            if self.buf[:1] == b"\xb7": self.four = True
            if self.buf[:1] == b"\xe9": self.four = False
            self.reset()
    def w_dr(self, v):
        if not self.cs0(): return
        self.buf += v.to_bytes(4, "big")[:self.n()]
        c = self.buf[0]
        alen = 4 if (self.four or c in (0x13, 0x0C, 0x3C, 0xBC, 0x6C, 0xEC)) else 3
        if c in (0x03, 0x0B, 0x3B, 0xBB, 0x6B, 0xEB, 0x13, 0x0C, 0x3C, 0xBC, 0x6C, 0xEC) \
                and self.addr is None and len(self.buf) >= 1 + alen:
            self.addr = int.from_bytes(self.buf[1:1 + alen], "big") % len(flash)
    def r_dr(self):
        if not self.cs0(): return 0xFFFFFFFF
        k = self.n(); c = self.buf[:1]
        if self.addr is not None:
            d = fl[self.addr:self.addr + k]; self.addr = (self.addr + k) % len(flash)
        elif c == b"\x9f":
            d = bytes([0xC8, 0x40, 0x19, 0x00])[:k]
        else:
            d = bytes(k)                                   # status registers: idle
        return int.from_bytes(bytes(d).ljust(4, b"\0"), "big")

spi = Spi()
regs_fn = {0x18003FF0: lambda: count.__setitem__("v", (count["v"] + 1000000) & 0xFFFFFFFF) or count["v"]}

t0 = time.time()
try:
    uc.emu_start(0xBFC00000, 0x80100000, timeout=secs * 1000000)
    a = [uc.reg_read(r) for r in (UC_MIPS_REG_A0, UC_MIPS_REG_A1, UC_MIPS_REG_A2, UC_MIPS_REG_A3)]
    su = fl[0x100000:0x100000 + 64]
    n = struct.unpack(">I", su[12:16])[0]
    same = bytes(uc.mem_read(0x100000, n)) == bytes(fl[0x100040:0x100040 + n])
    print(f"\n[uemu] at 0x80100000: a0-a3 {[hex(x) for x in a]}, RAM image == flash data: {same}")
    marks["kernel-entry"] = time.time() - t0
    if "--stop-at-entry" not in args:
        uc.emu_start(0x80100000, 0xFFFFFFFF, timeout=secs * 1000000)
except UcError as e:
    stop["why"] = stop["why"] or f"{e} at pc {uc.reg_read(UC_MIPS_REG_PC):#x}"
print(f"\n[uemu] {time.time() - t0:.1f}s pc={uc.reg_read(UC_MIPS_REG_PC):#x} stop: {stop['why']}")
from capstone import Cs, CS_ARCH_MIPS, CS_MODE_MIPS32, CS_MODE_BIG_ENDIAN
_cs = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN)
_pc = uc.reg_read(UC_MIPS_REG_PC)
try:
    for i in _cs.disasm(bytes(uc.mem_read((_pc & 0x1FFFFFFF) - 48, 96)), _pc - 48):
        print(f"  {'>' if i.address == _pc else ' '} {i.address:08x} {i.mnemonic} {i.op_str}")
except UcError:
    pass
print(f"[uemu] ra={uc.reg_read(UC_MIPS_REG_RA):#x} marks={marks}")
top = collections.Counter()
for (pc, a), n in reads.items():
    top[a] += n
print("[uemu] SPI commands (cmd, addr):", [(hex(c), hex(a) if a is not None else None) for c, a in spi.log[:12]], len(spi.log))
print("[uemu] most-read registers:", [(hex(a), n) for a, n in top.most_common(8)])
if "--writes" in args:
    for pc, a, sz, v in writes[-40:]:
        print(f"  W pc={pc:#x} {a:#x}/{sz} = {v:#x}")
