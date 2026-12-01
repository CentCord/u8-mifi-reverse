import struct, zlib, random

def crc32_raw(data, init=0):
    # 与固件一致的反射 CRC32：init 0、无最终异或
    crc = init
    for b in data:
        crc = (crc >> 8) ^ zlib.crc32(bytes([(crc ^ b) & 0xFF]))  # 占位，见下方正确实现
    return crc

# 正确的实现（表驱动）
_TABLE = []
for i in range(256):
    c = i
    for _ in range(8):
        c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
    _TABLE.append(c)

def crc32_fw(data, init=0):
    crc = init
    for b in data:
        crc = _TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc & 0xFFFFFFFF

def build_frame(data=b"", type_field=0, start=True):
    hdr = bytearray(276)
    struct.pack_into("<I", hdr, 0, 0x5A5AA5A5)
    # 1..24 保持 0
    for i in range(40):
        struct.pack_into("<I", hdr, 100 + i * 4, random.getrandbits(32))
    struct.pack_into("<I", hdr, 260, 276 + len(data))
    struct.pack_into("<I", hdr, 264, type_field)
    struct.pack_into("<I", hdr, 268, 0x89ABCDEF if start else 0xEFCDAB89)
    struct.pack_into("<I", hdr, 272, len(data))
    payload = bytes(hdr) + data
    payload += struct.pack("<I", crc32_fw(payload))
    # 转义 + 帧
    out = bytearray()
    for b in payload:
        if b in (0x7D, 0x7E):
            out += bytes([0x7D, b ^ 0x20])
        else:
            out.append(b)
    return bytes([0x7E]) + bytes(out) + bytes([0x7E])

def hexframe(*a, **kw):
    return build_frame(*a, **kw).hex()

if __name__ == "__main__":
    print("magic check 1515890085 =", hex(1515890085))
    f = build_frame(b"", 0)
    print("frame len", len(f), "hex head", f.hex()[:80])
