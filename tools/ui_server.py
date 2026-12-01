#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""飞猫 U8 本地 Web UI 服务器（绕过设备固件的 128KB 大文件缺陷）

背景：设备自带的 httpd 无法把 LZMA 解压后的 `static/js/.pnpm.js`（854,420 B）发出来，
      任何 >128KB 的 Web 资源都返回 Content-Length 后直接断开，导致前端永远停在加载页。

本脚本把网关机（6.bin）里解压出来的完整 Web 根目录放在本机提供，
只把 API 请求（/xml_action.cgi、/login.cgi、/fm_*）反向代理到设备 192.168.0.1:80。

用法:
    python3 ui_server.py            # 监听 http://127.0.0.1:8080
    python3 ui_server.py 9000       # 自定义端口

浏览器打开 http://127.0.0.1:8080 即可（登录仍然走设备的 digest 认证）。
"""
import os, sys, json, mimetypes, http.client
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smsat

WEBROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web", "www"))
DEVICE = ("192.168.0.1", 80)
PROXY_PREFIXES = ("/xml_action.cgi", "/login.cgi", "/fm_", "/cgi/")

class Handler(BaseHTTPRequestHandler):
    server_version = "U8UI/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[ui] %s - %s\n" % (self.address_string(), fmt % args))

    # ---------- proxy ----------
    def _proxy(self, method):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        auth = self.headers.get("Authorization")
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "auth_debug.log"), "a") as f:
                f.write("%s %s\n" % (method, self.path))
                if auth:
                    f.write("  AUTH: %s\n" % auth)
                if body:
                    f.write("  BODY: %r\n" % body[:400])
        except OSError:
            pass
        conn = http.client.HTTPConnection(*DEVICE, timeout=20)
        hdrs = {k: v for k, v in self.headers.items()
                if k.lower() not in ("host", "connection", "accept-encoding", "content-length")}
        hdrs["Host"] = "%s:%d" % DEVICE
        hdrs["Connection"] = "close"
        if body:
            hdrs["Content-Length"] = str(len(body))
        try:
            conn.request(method, self.path, body=body or None, headers=hdrs)
            r = conn.getresponse()
            data = r.read()
            self.send_response(r.status)
            for k, v in r.getheaders():
                if k.lower() in ("content-length", "connection", "transfer-encoding", "keep-alive"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(data)
        except Exception as e:
            msg = ("proxy error: %s" % e).encode()
            self.send_response(502)
            self.send_header("Content-Length", str(len(msg)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(msg)
        finally:
            conn.close()

    # ---------- static ----------
    def _static(self, method):
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path == "/":
            path = "/index.html"
        # /_local/* 从工具目录提供（侧载的调试页、扩展页面）
        if path.startswith("/_local/"):
            lf = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), path[len("/_local/"):]))
            if lf.startswith(os.path.dirname(os.path.abspath(__file__))) and os.path.isfile(lf):
                ctype = mimetypes.guess_type(lf)[0] or "application/octet-stream"
                with open(lf, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if method != "HEAD":
                    self.wfile.write(data)
                return
        # 去掉 SPA 路由（/pc/home 之类没有对应文件时回落 index.html）
        fs = os.path.normpath(os.path.join(WEBROOT, path.lstrip("/")))
        if not fs.startswith(WEBROOT) or not os.path.isfile(fs):
            fs = os.path.join(WEBROOT, "index.html")
        ctype = mimetypes.guess_type(fs)[0] or "application/octet-stream"
        if fs.endswith(".js"):
            ctype = "application/javascript"
        try:
            with open(fs, "rb") as f:
                data = f.read()
        except OSError:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(data)

    # ---------- dispatch ----------
    def _json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/api/sms/list"):
            try:
                self._json({"ok": True, "messages": smsat.read_messages()})
            except Exception as e:
                self._json({"ok": False, "error": str(e)}, 500)
            return
        if self.path.startswith(PROXY_PREFIXES):
            self._proxy("GET")
        else:
            self._static("GET")

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        if self.path.startswith("/api/sms/delete"):
            length = int(self.headers.get("Content-Length") or 0)
            try:
                req = json.loads(self.rfile.read(length) or b"{}")
                resp = smsat.delete_message(int(req.get("idx")))
                self._json({"ok": "OK" in resp, "raw": resp.strip()[-60:]})
            except Exception as e:
                self._json({"ok": False, "error": str(e)}, 500)
            return
        if self.path.startswith("/api/sms/send"):
            length = int(self.headers.get("Content-Length") or 0)
            try:
                req = json.loads(self.rfile.read(length) or b"{}")
                to, text = (req.get("to") or "").strip(), (req.get("text") or "")
                if not to or not text:
                    return self._json({"ok": False, "error": "缺少号码或内容"}, 400)
                resp = smsat.send_message(to, text)
                ok = "OK" in resp
                self._json({"ok": ok, "raw": resp[-120:]})
            except Exception as e:
                self._json({"ok": False, "error": str(e)}, 500)
            return
        self._proxy("POST")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Content-Length", "0")
        self.end_headers()

def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    if not os.path.isdir(WEBROOT):
        sys.exit("web root not found: %s" % WEBROOT)
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("Web root : %s" % WEBROOT)
    print("API proxy: http://%s:%d" % DEVICE)
    print("Open     : http://127.0.0.1:%d" % port)
    srv.serve_forever()

if __name__ == "__main__":
    main()
