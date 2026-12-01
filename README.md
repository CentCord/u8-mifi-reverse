# 飞猫 U8 (Flymodem U8 / FU8 6.6.6) 固件逆向与设备工具集

> 一台国产 4G 随身 WiFi（MiFi）的完整逆向记录：固件格式、分区、文件系统、签名策略、
> 隐藏的 AT 通道、Web API，以及在它上面做功能定制的可行路径。
>
> **本仓库只包含分析与自研工具，不包含任何厂商固件、刷机程序或第三方二进制。**

---

## 1. 设备与固件

| 项目 | 值 |
|---|---|
| 型号 | 飞猫 U8（产品名 `FM_U8`，型号 `LV01`，ASR `Nezha_MIFI`） |
| 芯片 | ASR1802/1803（Marvell PXA1802 衍生设计，刷机工具中标为 `PXA1826`） |
| 固件 | `FM_UA603_U8_RTA_6.6.6_<日期>` |
| 基带 | `FALCON_LW_M13_A0_AUOFF_MSA_1.057.072` |
| 系统 | **纯 RTOS**：ThreadX + Marvell OSA、lwIP、Mongoose 3.0 Web 服务 —— 无 Linux / 无 U-Boot / 无 busybox |
| 存储 | SPI-NOR 32 MiB（块 0x20000）、DDR3 128 MiB |
| 网络 | USB RNDIS，设备地址 `192.168.0.1` |

> 因此「刷 OpenWrt」在这台机器上不存在可行性，所谓刷机就是刷厂商的 9 张镜像。

## 2. 核心发现

1. **分区与签名策略**（`docs/02-firmware-images.md`）
   - 9 张镜像：`TIMH/OBMI/RBLI/OSLO/GRBI/WEBI/WIFI/RFBN/MADC`；
   - `2.bin`(OBM 引导) 与 `4.bin`(OSLO 主固件) 被 SHA-256 钉死，且 `4.bin` 的哈希在
     **RSA-2048 签名的 DTIM** 里（eFuse 锚定）→ 无 OEM 私钥不可改；
   - `3/5/6/7/8/9.bin` **完全没有哈希** → 可以修改并回刷，TIM 签名不受影响。

2. **私有文件系统格式**（`docs/01-filesystem.md`）
   - `FE CA FE CA` 魔术 + Adler-32 校验 + 0x88 字节记录头（tag/len/flags/128B 路径）+ payload；
   - `tools/parse_fs.py` 解包、`tools/repack_fs.py` 重打包，**已验证可字节级还原原镜像**；
   - `6.bin` 就是 Web 根目录（192 个文件），改前端只需重打包这一张。

3. **设备自带 Web UI 的缺陷**（`docs/04-device-interfaces.md` §3）
   - 前端主包 `static/js/.pnpm.js` 解压后 854 KB，而设备 httpd 无法发出 >128 KB 的资源
     （只回响应头就断连）→ 网页永远停在加载页；
   - 绕过方案：`tools/ui_server.py` 在本机提供解包出来的 Web 根目录，只把 API 反代到设备；
   - 永久修复：重打包 `6.bin` 时把大文件切片（未做哈希，可安全回刷）。

4. **隐藏的 AT 通道**：`TCP 192.168.0.1:8090`，无认证，标准 AT 语法
   - 可读 IMEI/ICCID/IMSI/信号/注册状态、锁频段、改 APN、**收短信**、工程模式等；
   - 厂商的「IMEI 修改工具」正是连这个端口。

5. **Web API 认证配方**（`docs/04-device-interfaces.md` §2）
   - 服务端是 Mongoose/3.0，realm `Highwmg`，默认 `admin/admin`；
   - 关键点：必须先 `GET /login.cgi` 且 digest 的 `uri` 写成 `/cgi/protected.cgi` 才点亮会话；
   - 业务接口：`GET|POST /xml_action.cgi?method=get|set&module=duster&file=<模块>`；
   - POST 的 body 必须以 `<?xml ...?>` 声明开头，否则 500。

6. **短信：能收不能发**（`docs/04-device-interfaces.md` §6）
   - 收：`AT+CMGF=1` + `AT+CMGL="ALL"`，返回 PDU，支持 UCS2 中文与长短信拼接；
   - 发：`AT+CMGS` 会把调制解调器的 AT 任务卡死（固件 bug），Web 的 `send_save_message` 是空壳；
   - 语音：网络侧无签约（拨号直接「忙」，设备连振铃都收不到）。

7. **fastboot 文件通道协议已逆出，但零售固件不认**（`docs/04-device-interfaces.md` §7）
   - 完整帧格式：`0x7E` + 276 字节头（magic `0x5A5AA5A5`）+ 数据 + CRC32 + `0x7E`，
     0x7D/0x7E 转义，hex 编码后作为 `AT+FILESYSTEM="..."` 发送；
   - 真机实测所有写法/生产模式均返回 `ERROR` —— 该命令只挂在工厂通道上。

## 3. 目录结构

```
docs/    逆向报告
  00-overview.md          总览：能力矩阵与改造路线
  01-filesystem.md        私有文件系统格式（含重打包规则）
  02-firmware-images.md   9 张镜像逐个分析、签名与加载地址
  03-flashing-tool.md     WTPTP/TIM/BLF 协议规格（Windows 刷机参考）
  04-device-interfaces.md AT 命令表、Web API 认证配方、短信实测
tools/
  at.py              AT 客户端（TCP 8090）
  smsat.py           短信读取（AT+CMGL → PDU 解码 → 长短信拼接）
  sms_forward.py     短信转发守护（通知/邮件/Bark/ntfy/webhook）
  ui_server.py       本地 Web UI + API 反向代理（绕开设备的 128KB 缺陷）
  u8api.js           浏览器端 API 客户端（MD5 + Digest + 会话）
  api.py             Python 版 API 客户端
  debug.html         模块调试台（浏览器里发 GET/SET、看原始 XML）
  sms.html           短信页面（收件箱 / 删除）
  parse_fs.py        解包 3/6/7.bin
  repack_fs.py       重打包（字节级验证）
  fb.py              fastboot 帧构造（研究用，零售固件不接受）
```

## 4. 快速开始

```bash
# 1) AT 通道
python3 tools/at.py "ATI" "AT+CGMM" "AT*CGMR" "AT+CSQ"

# 2) 本地 Web UI（设备自带网页坏掉时用这个）
python3 tools/ui_server.py            # 打开 http://127.0.0.1:8080

# 3) 读短信
python3 tools/smsat.py

# 4) 解包 / 重打包固件
python3 tools/parse_fs.py  <固件目录>
python3 tools/repack_fs.py <固件目录>
```

## 5. 短信转发到 iPhone

三种方式，按省心程度排序。

### 5.1 Bark（推荐，国内速度快，可自建）

App Store 装 [Bark](https://apps.apple.com/app/bark-customed-notifications/id1403753865)，
复制 App 里给的 key（形如 `AbCdEf123456`），然后：

```bash
python3 tools/sms_forward.py --bark AbCdEf123456
# 自建服务端：--bark https://bark.你的域名.com/AbCdEf123456
```

### 5.2 ntfy（开源，可自建，跨平台）

iPhone 装 [ntfy](https://apps.apple.com/app/ntfy/id1625396347)，订阅一个主题：

```bash
python3 tools/sms_forward.py --ntfy u8-sms-你的随机串
# 自建：--ntfy https://ntfy.你的域名.com/u8-sms-你的随机串
```

> 建议主题名带随机后缀，否则任何人都能订阅到你的短信。

### 5.3 邮件（SMTP → iPhone 邮件 App）

写一个 `tools/forward.json`：

```json
{
  "interval": 20,
  "notify": true,
  "smtp": {
    "host": "smtp.qq.com", "port": 465, "ssl": true,
    "user": "you@qq.com", "pass": "邮箱授权码", "to": "you@qq.com"
  }
}
```

iPhone 邮件 App 配好同一个邮箱即可收到推送。QQ 邮箱要用「授权码」而不是登录密码。

也可以同时开多个通道（`bark` + `ntfy` + `smtp` + `webhook` 都支持并存）。

配好后先自测通道（不用等真短信）：

```bash
python3 tools/sms_forward.py --bark 你的key --test
```

收到「U8 测试推送」就说明通了。macOS 上如果报 `CERTIFICATE_VERIFY_FAILED`，
说明 Python 缺根证书（python.org 安装包的常见问题），脚本会自动优先用 `certifi`，
没有则退化为不校验——生产环境建议 `pip install certifi`。

### 5.4 有自己服务器时

三种部署方式：

1. **Mac 常开 + 推送**：`sms_forward.py` 跑在插着 U8 的 Mac 上，通过 Bark/ntfy 推到手机。
   设备在 USB 后面（`192.168.0.0/24`），只有这台 Mac 能访问它的 AT 口，所以轮询必须在 Mac 上。
2. **Mac → 自己的服务器 → 手机**：`--webhook https://你的服务器/u8sms`，
   服务器收到后自己决定怎么推（可以存库、转发到 Telegram、接短信网关等）。
3. **用 launchd 让 Mac 开机自启**：

```xml
<!-- ~/Library/LaunchAgents/com.u8.smsforward.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.u8.smsforward</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>/绝对路径/tools/sms_forward.py</string>
    <string>--bark</string><string>你的key</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
```

```bash
launchctl load ~/Library/LaunchAgents/com.u8.smsforward.plist
```

## 6. 后续路线（改固件）

刷机在 Windows 上进行（厂商工具 `SWDConsole.exe` + BLF），协议细节见 `docs/03-flashing-tool.md`。

第一个目标：把 `6.bin` 里的 `.pnpm.js` 拆成 ≤128 KB 的分片并改 `index.html` 的加载顺序，
修好设备自带的网页后台。`6.bin` 没有哈希，重打包后 TIM 的 RSA 签名依然有效。

⚠️ 刷机前务必备份整片 flash；`2.bin`/`4.bin` 被签名钉死，刷错会进不了系统。

## 7. 免责声明

- 本项目仅用于**自有设备**的学习与研究；请遵守当地法律法规。
- 修改 IMEI 在中国大陆属于违法行为，本项目不提供、不鼓励任何 IMEI 相关实现。
- 修改射频参数可能违反型号核准/入网许可，请自行评估。
- 仓库不包含厂商固件、刷机工具、Web 资源等受版权保护的内容；
  分析结论中对厂商文件的引用仅为技术说明。

## 8. 交接

换机器/换会话继续开发时，用 `HANDOVER.md` 里那段提示词即可重建上下文。

## 9. License

本仓库中自研代码采用 MIT 协议，见 `LICENSE`。
