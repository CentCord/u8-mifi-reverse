#!/usr/bin/env python3
"""Parser for Marvell PXA1826 MiFi (Flymodem U8 "飞猫 U8") custom filesystem images
used in 3.bin / 6.bin / 7.bin.

Layout derived from evidence (see REPORT.md):
  Superblock, 0x14 bytes:
    +0x00 u32  magic 0xCAFEFECA  (little endian bytes FE CA FE CA)
    +0x04 u32  image checksum (CRC32, range/seed TBD)
    +0x08 u32  0x00001019  (format version)
    +0x0C u32  0
    +0x10 u32  0
  Records, packed back-to-back starting at 0x14:
    +0x00 u16  tag/attr  (unknown; constant 0x1000 in 6.bin, 0x87AB in 7.bin)
    +0x02 u16  magic 0xCAFE (bytes FE CA)
    +0x04 u24  data_len (payload length, little endian, 24-bit)
    +0x07 u8   flags    (observed 0,1,2,3)
    +0x08 char name[0x80]  backslash-separated path, NUL padded
    +0x88 u8   payload[data_len]
  Terminator: u32 0xDADADADA, then 0xFF fill to partition end.
"""
import struct, sys, os

def parse(path, verbose=True):
    d = open(path, 'rb').read()
    n = len(d)
    assert d[:4] == b'\xfe\xca\xfe\xca', 'bad magic'
    su = dict(checksum=struct.unpack_from('<I', d, 4)[0],
              version=struct.unpack_from('<I', d, 8)[0],
              f0c=struct.unpack_from('<I', d, 0xc)[0],
              f10=struct.unpack_from('<I', d, 0x10)[0])
    recs = []
    off = 0x14
    while off + 0x88 <= n:
        tag, m, ln, fl = struct.unpack_from('<HHBH', d, off)  # placeholder, fixed below
        tag, m = struct.unpack_from('<HH', d, off)
        ln = d[off+4] | (d[off+5] << 8) | (d[off+6] << 16)
        fl = d[off+7]
        if m != 0xCAFE:
            break
        raw = d[off+8:off+0x88]
        name = raw.split(b'\x00')[0].decode('latin1')
        data_off = off + 0x88
        data = d[data_off:data_off+ln]
        recs.append(dict(off=off, tag=tag, flags=fl, ln=ln, name=name,
                         data_off=data_off, data=data))
        off = data_off + ln
    tail = d[off:off+8]
    ok = (off + 4 <= n and d[off:off+4] == b'\xda\xda\xda\xda')
    if verbose:
        print(f'== {path}  size={n} (0x{n:x})')
        print(f'   superblock: magic={d[:4].hex()} crc32=0x{su["checksum"]:08x} '
              f'version=0x{su["version"]:04x} @0c=0x{su["f0c"]:x} @10=0x{su["f10"]:x}')
        print(f'   {"#":>3} {"offset":>9} {"data_off":>9} {"len":>7} {"tag":>6} {"fl":>3}  name')
        for i, r in enumerate(recs):
            print(f'   {i:3d} 0x{r["off"]:07x} 0x{r["data_off"]:07x} {r["ln"]:7d} '
                  f'0x{r["tag"]:04x} {r["flags"]:3d}  {r["name"]}')
        print(f'   records end @0x{off:x}; terminator ok={ok} ({tail.hex()}); '
              f'tail bytes={n-off} (0x{n-off:x})')
    return su, recs, d, ok

def extract(path, outdir, verbose=True):
    su, recs, d, ok = parse(path, verbose=verbose)
    for r in recs:
        name = r['name'].replace('\\', '/')
        dest = os.path.join(outdir, name)
        os.makedirs(os.path.dirname(dest) or outdir, exist_ok=True)
        open(dest, 'wb').write(r['data'])
    return su, recs, d, ok

if __name__ == '__main__':
    import sys
    # 用法: python3 parse_fs.py <固件目录> [镜像文件...]
    # 固件目录即解压后的 FU8_6.6.6 通刷包（含 3.bin/6.bin/7.bin）
    base = sys.argv[1] if len(sys.argv) > 1 else '.'
    names = sys.argv[2:] or ['3.bin', '6.bin', '7.bin']
    for f in names:
        parse(os.path.join(base, f))
        print()
