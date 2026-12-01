#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""U8 短信收发（走 AT 通道 TCP 8090）

设备固件的 Web `message` 模块只返回空列表（不读 SIM），所以收发直接走 AT：
  * 读取：AT+CMGL="ALL" → 解 PDU（支持长短信拼接、UCS2/GSM7）
  * 发送：构造 SMS-SUBMIT PDU（UCS2），AT+CMGS=<len>
"""
import socket, time, re

HOST, PORT = "192.168.0.1", 8090

# ---------- GSM 7bit ----------
GSM7 = ("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
        "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")

def _gsm7_decode(data: bytes) -> str:
    bits = "".join(f"{b:08b}" for b in data)
    out = []
    for i in range(0, len(bits) - 6, 7):
        out.append(int(bits[i:i + 7][::-1], 2))
    return "".join(GSM7[c] if c < len(GSM7) else " " for c in out)

# ---------- PDU 解码 ----------
def decode_ud(hexstr: str) -> str:
    # 有些固件对无 UDH 的短信直接返回明文（不是 PDU hex），原样返回
    if not re.fullmatch(r"[0-9A-Fa-f]+", hexstr or "") or len(hexstr) % 2:
        return hexstr
    data = bytes.fromhex(hexstr)
    off = 0
    if len(data) >= 3 and data[0] >= 3 and data[1] == 0x00 and data[2] == 0x03:
        off = 1 + data[0]                       # 跳过 UDH（长短信头）
    body = data[off:]
    try:
        s = body.decode("utf-16-be")
        if s.strip() and any(ord(c) > 127 for c in s):
            return s
    except Exception:
        pass
    try:
        return body.decode("utf-16-be")
    except Exception:
        return _gsm7_decode(body)

def _concat(hexstr: str):
    """返回 (ref, total, seq) 或 None；非 hex 直接 None"""
    if not re.fullmatch(r"[0-9A-Fa-f]+", hexstr or "") or len(hexstr) % 2:
        return None
    data = bytes.fromhex(hexstr)
    if len(data) >= 3 and data[0] >= 5 and data[1] == 0x00 and data[2] == 0x03:
        return data[3], data[4], data[5]
    return None

# ---------- PDU 编码（发送） ----------
def _bcd(num: str) -> str:
    digits = num.lstrip("+")
    if len(digits) % 2:
        digits += "F"
    return "".join(digits[i + 1] + digits[i] for i in range(0, len(digits), 2))

def encode_submit(to: str, text: str, smsc: str = "") -> str:
    to = to.strip()
    ton = "91" if to.startswith("+") else "81"
    da = f"{len(to.lstrip('+')):02X}{ton}{_bcd(to)}"
    try:
        text.encode("ascii")
        dcs, ud = "00", "".join(f"{c:02X}" for c in _gsm7_encode(text))
    except UnicodeEncodeError:
        dcs = "08"
        ud = text.encode("utf-16-be").hex().upper()
    tpdu = "11" + "00" + da + "00" + dcs + "AA" + f"{len(ud)//2:02X}" + ud
    smsc_field = f"{len(smsc)//2:02X}{smsc}" if smsc else "00"
    return smsc_field + tpdu

def _gsm7_encode(text: str) -> bytes:
    idx = [(GSM7.index(c) if c in GSM7 else 0x3F) for c in text]
    bits = ""
    for c in idx:
        bits += f"{c:07b}"[::-1]
    bits += "0" * ((8 - len(bits) % 8) % 8)
    return bytes(int(bits[i:i + 8][::-1], 2) for i in range(0, len(bits), 8))

# ---------- AT ----------
def _conn(wait=2.0):
    s = socket.create_connection((HOST, PORT), timeout=5)
    s.settimeout(wait)
    return s

def _cmd(s, cmd, wait=2.0):
    s.sendall((cmd + "\r\n").encode())
    buf, t = b"", time.time()
    while time.time() - t < wait:
        try:
            d = s.recv(16384)
            if not d:
                break
            buf += d
        except socket.timeout:
            break
    return buf.decode("utf-8", "replace")

def read_messages():
    s = _conn()
    try:
        _cmd(s, "AT+CMGF=1")
        raw = _cmd(s, 'AT+CMGL="ALL"', 4.0)
    finally:
        s.close()
    msgs, cur = [], None
    if not raw.strip() or "\ufffd" in raw:
        raise RuntimeError("AT 通道异常（返回乱码，需要给设备断电重启）")
    for ln in raw.replace("\r", "").split("\n"):
        ln = ln.strip()
        m = re.match(r'\+CMGL:\s*(\d+),"([^"]*)","([^"]*)",.*,"([^"]*)"', ln)
        if m:
            cur = {"idx": int(m.group(1)), "status": m.group(2),
                   "from": m.group(3), "time": m.group(4), "pdu": ""}
            msgs.append(cur)
            continue
        if cur is not None and ln and ln.upper() != "OK":
            cur["pdu"] = ln          # 可能是 PDU hex，也可能是设备直接给的明文
            cur = None
    # 长短信拼接
    parts, out = {}, []
    for x in msgs:
        x["text"] = decode_ud(x["pdu"]) if x["pdu"] else ""
        c = _concat(x["pdu"]) if x["pdu"] else None
        if c:
            ref, total, seq = c
            key = (x["from"], ref)
            parts.setdefault(key, {})[seq] = x
        else:
            out.append(x)
    for (frm, ref), seg in parts.items():
        ordered = [seg[k] for k in sorted(seg)]
        out.append({
            "idx": ordered[0]["idx"],
            "status": ordered[0]["status"],
            "from": frm,
            "time": ordered[0]["time"],
            "text": "".join(p["text"] for p in ordered),
            "parts": len(ordered),
        })
    out.sort(key=lambda m: m["idx"])
    return out

def delete_message(idx: int):
    s = _conn()
    try:
        return _cmd(s, f"AT+CMGD={idx}")
    finally:
        s.close()

def send_message(to: str, text: str, timeout=25.0):
    pdu = encode_submit(to, text)
    tpdu_len = len(pdu) // 2 - 1          # 去掉 SMSC 长度字节
    s = _conn(wait=1.0)
    try:
        s.sendall(b"AT+CMGF=0\r\n")       # 必须切回 PDU 模式，否则 CMGS=<len> 会被当成文本模式号码
        time.sleep(0.4)
        try:
            s.recv(512)
        except socket.timeout:
            pass
        s.sendall((f"AT+CMGS={tpdu_len}\r\n").encode())
        # 等 ">" 提示符再送 PDU
        buf, t = b"", time.time()
        while time.time() - t < 6:
            try:
                d = s.recv(512)
            except socket.timeout:
                break
            if not d:
                break
            buf += d
            if b">" in buf or b"ERROR" in buf:
                break
        if b">" not in buf:
            return "no prompt: " + buf.decode("utf-8", "replace")
        s.sendall(pdu.encode() + b"\x1a")
        buf, t = b"", time.time()
        while time.time() - t < timeout:
            try:
                d = s.recv(4096)
                if not d:
                    break
                buf += d
                if b"OK" in buf or b"ERROR" in buf:
                    break
            except socket.timeout:
                break
        return buf.decode("utf-8", "replace")
    finally:
        s.close()

if __name__ == "__main__":
    for m in read_messages():
        print(f"#{m['idx']} [{m['status']}] {m['from']} {m['time']}")
        print("   ", m["text"][:200])
