import struct, zlib, sys
for f in sys.argv[1:]:
    d = open(f, "rb").read()
    magic, hcrc, ts, size, load, ep, dcrc, os_, arch, typ, comp = struct.unpack(">7I4B", d[:32])
    name = d[32:64].split(b"\0")[0].decode()
    print(f"{f.split('tplink_')[-1]}: magic={magic:#x} size={size} ({size/2**20:.2f} MiB) load={load:#x} ep={ep:#x} comp={comp} name={name!r}")
    if comp == 1:
        out = zlib.decompressobj(16 + 15).decompress(d[64:64 + size])
        verdict = "OK" if len(out) <= 0x800000 else "OVER"
        print(f"   decompressed {len(out)} ({len(out)/2**20:.2f} MiB), cap 8.00 MiB -> {verdict}")
