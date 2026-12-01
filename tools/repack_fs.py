#!/usr/bin/env python3
"""Repack a Marvell PXA1826 MiFi filesystem image (3.bin/6.bin/7.bin format).

Round-trip verified byte-identical against all three original images.

Usage:
  from parse_fs import parse
  from repack_fs import pack
  su, recs, data, ok = parse('6.bin')
  img = pack(recs, version=su['version'], total_size=len(data))  # or total_size=None
"""
import struct, zlib

MAGIC = b'\xfe\xca\xfe\xca'
TERM  = b'\xda\xda\xda\xda'

def align4(n):
    return (n + 3) & ~3

def pack(records, version=0x1019, total_size=None, pad_byte=0xFF):
    """records: list of dicts with keys name(str, backslash), data(bytes),
       tag(int), flags(int).  Layout is rebuilt in list order.
       total_size: final image size (pad with 0xFF); None = no trailing fill."""
    out = bytearray()
    out += MAGIC
    out += b'\0\0\0\0'                     # checksum placeholder
    out += struct.pack('<I', version)
    out += b'\0' * 8
    for r in records:
        data = r['data']
        data = data + bytes([pad_byte]) * (align4(len(data)) - len(data))
        name = r['name'].encode('latin1')
        assert len(name) <= 0x7F, 'name too long for 0x80-byte field'
        ln = len(data)
        assert ln < (1 << 24)
        out += struct.pack('<HH', r.get('tag', 0x1000), 0xCAFE)
        out += bytes((ln & 0xFF, (ln >> 8) & 0xFF, (ln >> 16) & 0xFF, r.get('flags', 0) & 0xFF))
        out += name + b'\0' * (0x80 - len(name))
        out += data
    out += TERM
    end_records = len(out) - 4        # offset of 0xDADADADA
    if total_size is not None:
        assert len(out) <= total_size
        out += bytes([pad_byte]) * (total_size - len(out))
    # checksum covers out[8 : end_of_records]  (i.e. excluding MAGIC, checksum, TERM, trailing fill)
    chk = zlib.adler32(bytes(out[8:end_records])) & 0xFFFFFFFF
    struct.pack_into('<I', out, 4, chk)
    return bytes(out)

if __name__ == '__main__':
    import sys, os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from parse_fs import parse
    # 用法: python3 repack_fs.py <固件目录> [镜像文件...]
    base = sys.argv[1] if len(sys.argv) > 1 else '.'
    names = sys.argv[2:] or ['3.bin', '6.bin', '7.bin']
    for fn in names:
        su, recs, d, ok = parse(os.path.join(base, fn), verbose=False)
        img = pack(recs, version=su['version'], total_size=len(d))
        print(fn, 'roundtrip identical:', img == d, 'len', len(img), len(d))
