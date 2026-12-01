#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""U8 短信转发守护进程

轮询设备 SIM 收件箱，发现新短信就：
  * 打印到日志（sms_forward.log）
  * 落盘到 sms_log.jsonl（全量留档）
  * macOS 通知中心弹窗
  * 可选：POST 到 webhook（企业微信/钉钉/自建服务）
  * 可选：SMTP 发邮件

用法:
    python3 sms_forward.py                 # 默认 30 秒一轮，只在有新短信时动作
    python3 sms_forward.py --interval 10
    python3 sms_forward.py --webhook https://example.com/hook
    python3 sms_forward.py --notify off    # 关掉 macOS 通知

配置文件（同目录 forward.json，可选）:
    {"interval": 30, "webhook": "https://...", "notify": true,
     "smtp": {"host":"smtp.qq.com","port":465,"user":"a@qq.com","pass":"授权码","to":"b@qq.com"}}

首次启动会把"当前已存在的短信"标记为已读，不会补发历史。
"""
import argparse, json, os, subprocess, sys, time, hashlib, urllib.request, ssl

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import smsat

STATE = os.path.join(HERE, "forward_state.json")
LOG = os.path.join(HERE, "sms_log.jsonl")
APPLOG = os.path.join(HERE, "sms_forward.log")

def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
    print(line, flush=True)
    try:
        with open(APPLOG, "a", encoding="utf8") as f:
            f.write(line + "\n")
    except OSError:
        pass

def load_state():
    if os.path.exists(STATE):
        try:
            return set(json.load(open(STATE)))
        except Exception:
            pass
    return None

def save_state(seen):
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(sorted(seen), f)
    os.replace(tmp, STATE)

def fp(m):
    raw = f"{m.get('from')}|{m.get('time')}|{m.get('text')}"
    return hashlib.sha1(raw.encode("utf8")).hexdigest()[:16]

def notify(title, body):
    try:
        subprocess.run(["osascript", "-e",
                        f'display notification {json.dumps(body)} with title {json.dumps(title)} sound name "Ping"'],
                       check=False, timeout=8)
    except Exception:
        pass

def _ssl_ctx():
    """macOS 上 python.org 版 Python 常常没有根证书，优先用 certifi，缺失时退化为不校验。"""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx


def post_json(url, obj):
    data = json.dumps(obj, ensure_ascii=False).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10, context=_ssl_ctx()) as r:
        return r.status

def push_bark(target, title, body):
    """Bark（iPhone 推送，支持自建服务端）
    target 可以是 key（自动拼 https://api.day.app/），也可以是完整 URL。"""
    base = target.strip().rstrip("/")
    if not base.startswith("http"):
        base = "https://api.day.app/" + base
    payload = json.dumps({"title": title, "body": body, "group": "U8", "sound": "ping"}).encode()
    req = urllib.request.Request(base, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10, context=_ssl_ctx()) as r:
        return r.status

def push_ntfy(topic, title, body):
    """ntfy（开源推送，可自建；iOS 有官方 App）
    topic 可以是完整的 https://你的服务器/主题，也可以只是主题名（默认 ntfy.sh）。"""
    url = topic.strip()
    if not url.startswith("http"):
        url = "https://ntfy.sh/" + url
    data = (title + "\n" + body).encode()
    req = urllib.request.Request(url, data=data, headers={"Title": "U8 SMS", "Tags": "sms"})
    with urllib.request.urlopen(req, timeout=10, context=_ssl_ctx()) as r:
        return r.status

def send_mail(cfg, subject, body):
    import smtplib
    from email.mime.text import MIMEText
    from email.header import Header
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = Header(subject, "utf-8")
    msg["From"] = cfg["user"]
    msg["To"] = cfg["to"]
    cls = smtplib.SMTP_SSL if cfg.get("ssl", True) else smtplib.SMTP
    with cls(cfg["host"], cfg.get("port", 465), timeout=15) as s:
        s.login(cfg["user"], cfg["pass"])
        s.sendmail(cfg["user"], [cfg["to"]], msg.as_string())

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=int)
    ap.add_argument("--webhook")
    ap.add_argument("--bark", help="Bark key 或自建服务 URL，推送到 iPhone")
    ap.add_argument("--ntfy", help="ntfy 主题或自建 URL")
    ap.add_argument("--notify", choices=["on", "off"])
    ap.add_argument("--once", action="store_true", help="只跑一轮（调试用）")
    ap.add_argument("--test", action="store_true", help="发送一条测试推送后退出（不读设备）")
    args = ap.parse_args()

    cfg = {"interval": 30, "webhook": "", "notify": True}
    cpath = os.path.join(HERE, "forward.json")
    if os.path.exists(cpath):
        try:
            cfg.update(json.load(open(cpath)))
        except Exception as e:
            log(f"forward.json 解析失败: {e}")
    if args.interval: cfg["interval"] = args.interval
    if args.webhook: cfg["webhook"] = args.webhook
    if args.bark: cfg["bark"] = args.bark
    if args.ntfy: cfg["ntfy"] = args.ntfy
    if args.notify: cfg["notify"] = (args.notify == "on")

    if args.test:
        title, body = "U8 测试推送", "这条通知来自 sms_forward.py --test，收到说明通道已通。"
        if cfg["notify"]:
            notify(title, body); log("macOS 通知：已发送")
        if cfg.get("bark"):
            try: push_bark(cfg["bark"], title, body); log("Bark：已发送")
            except Exception as e: log(f"Bark 失败: {e}")
        if cfg.get("ntfy"):
            try: push_ntfy(cfg["ntfy"], title, body); log("ntfy：已发送")
            except Exception as e: log(f"ntfy 失败: {e}")
        if cfg["webhook"]:
            try: post_json(cfg["webhook"], {"test": True, "text": body}); log("webhook：已发送")
            except Exception as e: log(f"webhook 失败: {e}")
        if cfg.get("smtp"):
            try: send_mail(cfg["smtp"], title, body); log("邮件：已发送")
            except Exception as e: log(f"邮件失败: {e}")
        if not any([cfg["notify"], cfg.get("bark"), cfg.get("ntfy"), cfg["webhook"], cfg.get("smtp")]):
            log("没有配置任何推送通道：用 --bark/--ntfy/--webhook 或 forward.json 的 smtp")
        return

    seen = load_state()
    first = seen is None
    if first:
        seen = set()
    log(f"启动：间隔 {cfg['interval']}s，webhook={'有' if cfg['webhook'] else '无'}，通知={cfg['notify']}，"
        f"{'首次运行，历史短信不补发' if first else f'已记录 {len(seen)} 条历史'}")

    fail = 0
    while True:
        try:
            msgs = smsat.read_messages()
            fail = 0
            if first:                       # 首次运行只做基线，不补发历史
                for m in msgs:
                    seen.add(fp(m))
                save_state(seen)
                log(f"基线已完成：记录了 {len(seen)} 条历史短信，之后只推送新短信")
                first = False
                if args.once:
                    break
                time.sleep(max(5, cfg["interval"]))
                continue
            new = [m for m in msgs if fp(m) not in seen]
            for m in new:
                seen.add(fp(m))
                line = f"新短信 [{m.get('from')}] {m.get('time')} : {m.get('text')}"
                log(line)
                try:
                    with open(LOG, "a", encoding="utf8") as f:
                        f.write(json.dumps({"ts": time.time(), **m}, ensure_ascii=False) + "\n")
                except OSError:
                    pass
                if cfg["notify"]:
                    notify(f"短信 · {m.get('from')}", m.get("text", "")[:180])
                if cfg.get("bark"):
                    try:
                        push_bark(cfg["bark"], f"短信 · {m.get('from')}", m.get("text", "")[:400])
                    except Exception as e:
                        log(f"Bark 失败: {e}")
                if cfg.get("ntfy"):
                    try:
                        push_ntfy(cfg["ntfy"], f"短信 · {m.get('from')}", m.get("text", "")[:400])
                    except Exception as e:
                        log(f"ntfy 失败: {e}")
                if cfg["webhook"]:
                    try:
                        post_json(cfg["webhook"], {"from": m.get("from"), "time": m.get("time"),
                                                   "text": m.get("text")})
                    except Exception as e:
                        log(f"webhook 失败: {e}")
                if cfg.get("smtp"):
                    try:
                        send_mail(cfg["smtp"], f"U8 短信 · {m.get('from')}", m.get("text", ""))
                    except Exception as e:
                        log(f"邮件失败: {e}")
            if new or first:
                save_state(seen)
                first = False
        except Exception as e:
            fail += 1
            if fail in (1, 5) or fail % 30 == 0:
                log(f"读取失败（第 {fail} 次）: {e}")
        if args.once:
            break
        time.sleep(max(5, cfg["interval"]))

if __name__ == "__main__":
    main()
