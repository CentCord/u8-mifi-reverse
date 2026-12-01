# 飞猫 U8 设备在线接口手册（AT 通道 + Web API）

本文件记录**在真机上验证通过**的控制通道。配合 `00-overview.md`（固件结构）使用。

---

## 1. AT 命令通道：TCP `192.168.0.1:8090`（无认证）

厂商的 `fastboot0.exe`（即 `crackimei.exe`）就是连这个端口。标准 AT 语法，`\r\n` 结尾。

```bash
python3 工具/at.py "ATI" "AT+CGMM" "AT*CGMR" "AT+CSQ"
```

已实测：

| 用途 | 命令 | 返回示例 |
|---|---|---|
| 模块/固件 | `ATI` / `AT+CGMM` / `AT*CGMR` | `ASR, Inc.` / `Nezha_MIFI` / `FM_UA603_U8_RTA_6.6.6_20251216` |
| IMEI / ICCID / IMSI | `AT+CGSN` / `AT*ICCID?` / `AT+CIMI` | `<IMEI-REDACTED>` |
| 信号/注册 | `AT+CSQ` / `AT+CEREG?` | `+CSQ: 26,99` / `+CEREG: 3,1,...` |
| **短信** | `AT+CMGF=1`、`AT+CNMI=2,1,0,0,0`、`AT+CMGL="ALL"` | 全部 `OK`，SIM 存储 50 条 |
| **语音** | `AT+CLCC` `AT+CHLD=?` `AT+CCWA?` `AT+CLIP?` `AT+VTS=?` `AT+CPAS` | 协议栈完整，`+CPAS: 0` |
| 频段 | `AT*BAND?` | `*BAND:5,0,0,128,0,0,2,1,0` |
| APN | `AT+CGDCONT?` | `1,"IPV4V6","CMNET.MNC002.MCC460.GPRS"` |
| 网络模式 | `AT+WIFIBAND?` `AT*NTP?` `AT+CFUN?` | `+WIFIBAND:0 5G` |
| 工程模式 | `AT*PROD=0/1` | 可切换（`*PROD: 1`） |
| 型号 | `AT+MODELNAME?` | `LV01` |

> 注意：AT 端口一次只接受一个连接，脚本里每条命令单独建连、间隔 0.3s 以上最稳。
> `AT+FILESYSTEM` / `AT+READSECSTATE` / `AT+FLASHAPP` 这些 factory 命令**不在**这个 AT 解析器里
> （返回 `ERROR`），它们走 fastboot 任务自己的二进制协议（`==A==`/`==B==` 帧），尚未逆完。

---

## 2. Web API：完整认证配方（已跑通）

### 2.1 关键结论

* 服务端是 **Mongoose/3.0**，realm `Highwmg`，凭据 `admin` / `admin`（`www\data\pswd.htdigest`
  里的 `MD5("admin:Highwmg:admin")` = `2633d80c1ab67f5b1b86387181d8f3ec`）。
* **必须先登录**：`GET /login.cgi`，并且 Authorization 里 digest 的 `uri` 要写成
  **`/cgi/protected.cgi`**（不是请求路径 `/login.cgi`）。成功时首次返回 `first login`。
* 登录后，所有业务请求走
  `GET /xml_action.cgi?method=get&module=duster&file=<模块>`
  （digest 的 `uri` 固定写 `/cgi/xml_action.cgi`）。
* **未登录时**：GET 会退回静态文件查找（返回 `404 www\xml_action.cgi…` 并打印整个请求），
  POST 返回 `<RGW><login_status>UNAUTHORIZED</login_status></RGW>`。
* POST(set) 的 body **必须以 `<?xml version="1.0" encoding="US-ASCII" ?>` 开头**，
  否则设备返回 `500 CGI parse error`。

### 2.2 可直接用的客户端

* Python：`工具/api.py`（`API().login()` → `API().req("get","lan")`）
* 浏览器：`工具/u8api.js`（`getFile()/setFile()`，内含 MD5 与 digest，已在 Node 中对真机验证）
* 调试台页面：`http://127.0.0.1:8080/_local/debug.html`

### 2.3 模块实测结果

| 模块 | 结果 | 说明 |
|---|---|---|
| `lan` | ✅ | DHCP/IP/DNS 配置 |
| `wan` | ✅ | 拨号状态、网络模式、prefer_mode |
| `device_management` | ✅ | 已连设备列表（含 MAC/名称/在线时长） |
| `admin` | ✅ | **明文返回** `admin` / `admin`、httpd 端口、会话超时 |
| `statistics` | ✅ | WAN 收发字节数 |
| `detailed_log` | ✅ | 拨号日志、登录日志 |
| `message` | ✅ | **完整短信后端**：`get_message` / `send_save_message` / `set_message` / `sms_setting` / `sms_capacity_info` |
| `phonebook` | ✅ | 电话本 |
| `ussd` | ✅ | USSD |
| `control_telnet` | ✅ | `<enable_telnet/>`（但固件里没有 telnet 服务，见 §4） |
| `custom_fw` | ✅ | 自定义规则开关 |
| `upgrade_firmware` | ✅ | 升级状态机、SD 卡升级支持 |
| `firewall` / `port_forwarding` / `time_setting` / `pin_puk` / `power_off` | ✅ | 常规 |
| `diagnostic` | ⚠️ | 结构是 `command/arg/output`，但下发即 `CGI parse error`，语义待破 |
| `status1` | ❌ 404 | 仪表盘模块，无论怎么调都退回静态 404（`status2`/`sysinfo` 则是 400） |
| `config_save` | ❌ 500 | `CGI parse error`，需要正确模板 |

### 2.4 收短信的最小请求

```http
POST /xml_action.cgi?method=set&module=duster&file=message
Authorization: Digest ... uri="/cgi/xml_action.cgi" ...

<?xml version="1.0" encoding="US-ASCII" ?>
<RGW><message><get_message><page_number>1</page_number><mem_store>SM</mem_store></get_message></message></RGW>
```

返回里 `<get_message><message_list>` 就是短信列表。当前 SIM 里 0 条，所以是空的；
`AT+CPMS?` 同样报 `0,50`。**要验证读取，需要先给这张卡发一条短信。**

---

## 3. 设备自带 Web UI 的致命缺陷（已定位）

* `static/js/.pnpm.js` 解压后 854,420 字节，设备 httpd **只发响应头就断连，实际 0 字节**；
* 117,550 字节的 `index.js` 正常，因此上限约 **128 KB**（应该是 LZMA 解压输出缓冲区大小）；
* 结果：Vue 应用永远停在 Flymodem 加载页 —— **这就是"网页端进不去"的真正原因**，与网络无关。

绕过方案：`工具/ui_server.py` 在本机提供完整 Web 根目录（来自 `6.bin` 解包），
只把 `/xml_action.cgi`、`/login.cgi`、`/fm_*` 反代到设备。

```
python3 "逆向分析/工具/ui_server.py"     # → http://127.0.0.1:8080
```

永久修复（需刷机）：把 `.pnpm.js` 拆成 ≤128KB 分片，或以非压缩形式存入文件系统。
`6.bin` 没有哈希校验，重打包回刷不会破坏 TIM 的 RSA 签名。

---

## 4. 关于"要个 shell"

* 固件是 ThreadX RTOS，**没有 shell、没有 telnetd、没有 sshd**（全镜像字符串扫描：
  无 `telnet`/`busybox`/`sh` 服务端）。
* 文件系统里那个 `www\xmldata\control_telnet.xml` 是**遗留配置**，即使置 1 也没有服务端接。
* 实际等价能力 = **AT 命令（8090）+ Web API（80）**：
  * 读 IMEI/ICCID/信号、锁频段、改 APN、收发短信、查日志；
  * 通过 `upgrade_firmware`、`config_save`、`custom_fw` 等模块做配置级操作。
* 真正"在设备上跑代码"只有两条路：刷自制固件（`6.bin` 可改，`4.bin` 被签名锁死），
  或攻破 fastboot 的 `AT+FILESYSTEM` 通道直接写文件。

---

## 5. 待办

1. 给 SIM 发一条测试短信 → 验证 `message` 模块的读取链路。
2. 逆 `fastboot0.exe` 的 `AT+FILESYSTEM` 二进制帧（`==A==`/`==B==`）→ 不刷机写文件。
3. `diagnostic` 模块的命令语义（若可执行命令，等于拿到命令执行）。
4. 6.bin 的 chunk 化改造（修好自带 Web UI）。

---

## 6. 短信实测结论（重要）

| 能力 | 状态 | 说明 |
|---|---|---|
| **接收** | ✅ 可用 | 走 AT：`AT+CMGF=1` + `AT+CMGL="ALL"`，返回 PDU；已成功解码中文 UCS2 + 长短信 UDH 拼接 |
| 删除 | ✅ 可用 | `AT+CMGD=<idx>` |
| **发送（AT）** | ❌ 不可用 | `AT+CMGF=0` + `AT+CMGS=<len>` 会把调制解调器的 **AT 任务卡死**（之后 8090 只吐 `0xEF` 乱码），只能断电重启恢复 |
| **发送（Web API）** | ❌ 空壳 | `send_save_message` 只是把请求 XML 回显，无 `sms_result`，什么都没发出去 |
| 收件箱列表（Web API） | ❌ 死接口 | `message` 模块永远返回 `<message_list/>`，不读 SIM |

所以这一版固件的短信**只能收、不能发**。接收链路的实现见 `工具/smsat.py`，
转发守护进程见 `工具/sms_forward.py`。

真机验证补充：
* **个人短信（P2P）可以收到**，实测从手机 `<SENDER-NUMBER-REDACTED>` 发来的短信在 17:51:17 到达 SIM（占用数 2→3）；
* **语音被网络侧禁掉**：呼叫该号提示"正在通话中"，但设备侧 `AT+CLCC` 全程无 `RING`，说明是 HSS/MSC 直接拒绝，
  与设备无关（且本机无麦克风，本来也不能通话）；
* 固件对**不带 UDH 的短信直接返回明文**（不是 PDU hex），解码器需要区分两种返回；
* 短信正文极短时（如单字符 `1`）要按明文处理，不能用长度阈值过滤。

### 6.1 已实现：短信转发

```
python3 工具/sms_forward.py --interval 20            # macOS 通知 + 本地留档
python3 工具/sms_forward.py --webhook https://...    # 追加 POST 到 webhook
```
配置文件 `工具/forward.json`：`{"interval":30,"webhook":"","notify":true,"smtp":{...}}`。
首次运行只做基线，不补发历史；状态保存在 `forward_state.json`，全量留档 `sms_log.jsonl`。

---

## 7. `AT+FILESYSTEM`（fastboot 文件通道）逆向结果 —— **本机不可用**

### 7.1 协议已完整逆出（`fastboot0.exe` 真机逻辑）

厂商工具走的确实是 TCP `8090`，发送一行：

```
AT+FILESYSTEM="<hex>"
```

其中 `<hex>` 是下面这个帧的十六进制：

```
7E                        ; 帧起始
[276B header + data + 4B CRC32]   ; 其中 0x7D/0x7E 用 0x7D + (byte^0x20) 转义
7E                        ; 帧结束
```

头结构（276 字节，小端）：

| 偏移 | 类型 | 含义 |
|---:|---|---|
| 0 | u32 | 固定 magic `0x5A5AA5A5` |
| 4..99 | — | 全 0 |
| 100..259 | 40×u32 | 由 `srand(time)` 生成的填充（设备侧忽略） |
| 260 | u32 | `276 + data_len` |
| 264 | u32 | 类型/参数（push、dir、pull 等） |
| 268 | u32 | 帧类型：`0x89ABCDEF` 起始 / `0xEFCDAB89` 结束 |
| 272 | u32 | 数据长度 |
| 276 | data | 实际数据 |
| +len | u32 | **CRC32**（反射多项式 0xEDB88320，初值 0，无最终异或，范围 = 头+数据） |

响应同样是 `7e`…`7e` 之间的 hex 串（同样的转义），首 4 字节为状态/长度。

### 7.2 但设备不认这条命令

在真机上用**符合上述规格的帧**测试（`工具/fb.py` 可生成）：

| 发送形式 | 结果 |
|---|---|
| `AT+FILESYSTEM=""` | `ERROR` |
| `AT+FILESYSTEM="7e7e"` | `ERROR` |
| 合法帧（正确 magic + CRC + 转义） | `ERROR` |
| 合法帧 + `AT*PROD=1`（生产模式） | `ERROR` |
| 无引号 / 大写 hex / 小写 `at+` | 全部 `ERROR` |

结论：**零售版 6.6.6_20251216 的 AT 解析器没有注册这条命令**。
固件里 fastboot 任务是完整的（push/pull/dir/delete/format/readNV/readIMEI 全在 `cpz6`），
但它只挂在工厂/UART 通道上，或者需要开机时就处于特定状态——普通 TCP AT 口够不到。

### 7.3 因此"不刷机写文件"这条路在本机走不通

要拿到文件写入能力，只剩：
1. **WTPTP 刷机**（改 `6.bin`，未做哈希，最确定）；
2. 逆向设备自带 Web 升级包（`fupgrade.bin`）格式，风险高（可能变砖）；
3. 拆机接 UART，走工厂 fastboot 通道（硬件操作）。
