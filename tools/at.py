#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""飞猫 U8 (ASR1802/1803) AT 客户端 —— 走设备内置 AT 通道 TCP 192.168.0.1:8090

用法:
    python3 at.py "AT+CGSN"                 # 单条
    python3 at.py "AT+CSQ" "AT*BAND?"       # 多条
    python3 at.py -i                        # 交互模式 (ctrl-d 退出)

注意:
  * 设备 AT 通道为单连接，脚本每条命令独立建连，间隔 0.2s。
  * 部分命令(AT+COPS?/AT+CGATT?) 在某些时刻会超时，重试即可。
"""
import socket, sys, time

HOST, PORT = "192.168.0.1", 8090

def at(cmd, wait=2.0, host=HOST, port=PORT):
    s = socket.create_connection((host, port), timeout=5)
    s.settimeout(wait)
    s.sendall((cmd + "\r\n").encode())
    out, t0 = b"", time.time()
    while time.time() - t0 < wait:
        try:
            d = s.recv(16384)
            if not d:
                break
            out += d
        except socket.timeout:
            break
    s.close()
    return out.decode("utf-8", "replace")

def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    if args[0] in ("-i", "--interactive"):
        print("U8 AT 交互模式，Ctrl-D 退出")
        while True:
            try:
                line = input("AT> ").strip()
            except EOFError:
                break
            if not line:
                continue
            print(at(line).rstrip())
            time.sleep(0.2)
        return
    for c in args:
        print(at(c).rstrip())
        time.sleep(0.2)

if __name__ == "__main__":
    main()
