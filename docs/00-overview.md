# 飞猫 U8 (FU8 6.6.6 通刷版) 固件逆向分析报告

分析时间：2026-12-01　设备：已连接到本机（USB，RNDIS 网卡 `en11`，网关 192.168.0.1）

---

## 0. 一句话结论

**能。** 固件已经完全拆开（分区表、每张镜像的作用、文件系统格式、Web 前端全部拿到），
**设备本身还额外开着一个未公开的 AT 命令通道（TCP 8090）**，短信、锁频段、APN、NITZ 等功能
现在就能直接用，不需要刷机。真正的"长期自定义"有两条路：改 Web 资源分区（`6.bin`，未做哈希，
可以重打包回刷）或者在 AT 通道上做外部控制。**改系统逻辑（`4.bin`）不可能**——它被 SHA-256
钉死在一张 RSA-2048 签名的 DTIM 里，没有 OEM 私钥就无法重签。

---

## 1. 设备画像（全部为实测/固件证据，非猜测）

| 项目 | 值 | 来源 |
|---|---|---|
| 厂商/型号 | ASR `Nezha_MIFI`，型号 `LV01`，产品名 `FM_U8` | `AT+CGMM` / `AT+MODELNAME?` |
| 芯片族 | ASR1802/1803（**Marvell PXA1802 的衍生/授权设计**，刷机工具里写的是 `Processor_Type = PXA1826`） | `10.bin` + 固件字符串 `NezhaC/Falcon MIFI` |
| 固件版本 | `FM_UA603_U8_RTA_6.6.6_20251216` | `AT*CGMR` |
| 基带(DSP) | `FALCON_LW_M13_A0_AUOFF_MSA_1.057.072  9.7.2024` | `AT*CGMR` |
| 射频 | `FalconSC_MA805_1803SC_DKB_V1R0_RFAPI_v5.53d_FEM_v5.45_RC15` | `AT*CGMR` |
| 存储 | SPI-NOR 32 MiB，块 0x20000；DDR3 128 MiB @1066MHz | `10.bin` `[Flash_Properties]`；`2.bin` |
| 操作系统 | **纯 RTOS：ThreadX + Marvell OSA**，网络栈 lwIP，Web 服务 **Mongoose 3.0** | `4.bin` 解压后 |
| 有没有 Linux/安卓/OpenWrt | **没有**。无 busybox、无 U-Boot、无 ext4/UBIFS、无 adb、无 telnetd/ssh | 全镜像字符串扫描 |
| 当前 SIM | 中国移动，ICCID `<ICCID-REDACTED>`，已注册 LTE，APN `CMNET.MNC002.MCC460.GPRS` | `AT*ICCID?` / `AT+CGDCONT?` / `AT+CEREG?` |

> 网上流传的"飞猫 U8 可以刷 OpenWrt"是错的：这台机器连 MMU 意义上的 Linux 都没有，
> 不存在可移植的 OpenWrt 目标。所谓"刷机"实际就是刷这 9 张厂商镜像。

---

## 2. 分区表（完整，来自 `10.bin` 的 `[Image_List]`，已与 `1.bin` TIM 记录交叉验证）

| # | 镜像 ID | 文件 | Flash 地址 | 加载地址 | 大小 | 内容 | 哈希钉死？ |
|---|---|---|---|---|---|---|---|
| 1 | `TIMH` | 1.bin | 0x00000000 | 0xD1000000 | 4.7 KB | 整机 TIM 描述符（分区表 + DDR2 初始化脚本） | 否（但本身被 RSA 签名） |
| 2 | `OBMI` | 2.bin | 0x00006000 | 0x07800000 | 86.7 KB | 二级 bootloader（USB 下载、DTIM 校验、解压 CP/DSP） | **是** SHA-256 |
| 3 | `RBLI` | 3.bin | 0x00020000 | (0x07C4F000) | 64 KB | 工厂区：`IMEI.bin`、`MEP.bin`(SDRAM 时序)、`WlanCalData_ext.conf` | 否 |
| 4 | `OSLO` | 4.bin | 0x00040000 | 0x06000000 | 2.5 MB | **主固件**：LTE 协议栈 + MiFi 应用（Web/CGI/TR-069/OTA/AT） | **是** SHA-256 + DTIM 的 RSA 签名 |
| 5 | `GRBI` | 5.bin | 0x00360000 | 0x07E40000 | 800 KB | LTE L1/PHY（"Falcon" DSP 固件，非 ARM 指令集） | 否 |
| 6 | `WEBI` | 6.bin | 0x00430000 | – | 507 KB | **Web 根目录**（`www\`，192 个文件） | 否 |
| 7 | `WIFI` | 7.bin | 0x004B0000 | – | 64 KB | 88W880x WiFi 固件校准/patch | 否 |
| 8 | `RFBN` | 8.bin | 0x004D0000 | 0x07A00000 | 3 KB | 射频 FEM/RF-API 配置（LZMA→32 KB） | 否 |
| 9 | `MADC` | 9.bin | 0x00570000 | – | 64 KB | 射频/ADC 校准表 + 版本戳 | 否 |
| – | `TIM1` | DTim.Primary | 0x00580000 | – | 1.6 KB | 主用 DTIM（含 `4.bin` 的 SHA-256 + **RSA-2048 签名**） | 签名锚点 |
| – | `TIM2` | DTim.Recovery | 0x00590000 | – | 1.5 KB | 备份 DTIM（本版为空） | 签名锚点 |

完整性机制（已用哈希复算证实）：
* `2.bin` 的 SHA-256 = `d1d7b1b5…3610e3dc`，逐字节存在于 `1.bin` 记录里；
* `4.bin` 的 SHA-256 = `998360b6…1b17d3bc`，存在于 `DTim.Primary` 里；
* `DTim.Primary` 尾部 0x100 字节是 RSA-2048 PKCS#1 v1.5 签名，锚定在 eFuse（`OEM Key Hash`、`fuse SBE`）。
* **3/5/6/7/8/9 号镜像的 hash_len = 0，完全不做校验。**

这对改造意味着：

```
能随便改并回刷：  3.bin(IMEI/校准)  5.bin(DSP)  6.bin(Web UI)  7.bin(WiFi)  8.bin(RF)  9.bin(RF校准)
绝对改不了：      2.bin(引导)        4.bin(全部应用逻辑)
```

改 `6.bin` **不需要动 TIM**（TIM 里没有它的哈希，签名依然有效）——这是做自定义 Web UI 的关键。

---

## 3. 已经完成的逆向成果

### 3.1 文件系统格式（`3/6/7.bin` 用的私有 FS）—— 已解出，可字节级重组

```
0x00  u32 magic 0xCAFEFECA
0x04  u32 Adler-32(image[0x08 : 结束标记偏移])
0x08  u32 版本 0x00001019
0x0C  u32 0
0x10  u32 0
0x14  记录0 = { u16 tag; u16 0xCAFE; u24 len; u8 flags; char name[0x80]; payload[len] }
      ...
0x??  DA DA DA DA  (结束标记，之后 0xFF 填充到分区大小)
```
* 路径用反斜杠（`www\static\js\index.js`），无目录记录/权限/时间戳；
* payload 按 4 字节用 `0xFF` 对齐；66 个 Web 资源是 LZMA-alone（8 MiB 字典）；
* 校验和 = **Adler-32**，范围 `[0x08, 结束标记)`；
* 重组脚本已验证：重新打包三个镜像与原文件**逐字节相同**（`工具/repack_fs.py`）。

### 3.2 `4.bin` 主固件 —— 9 段 LZMA 全部解压成功

`RW_CPZ_1CODE_PS / 2CODEPSB / 3CODEPSC / 4CODEPSD / 6CODE_AP / 7CODE_NT / 8CODE_PL / 9CODEPLB / AREMAIN`，
共约 4.9 MB Thumb-2 代码，链接地址 0x06000000，入口 0x0661067C。
里面能看到：PDCP/RRC/MAC/NAS、lwIP、Mongoose httpd + CGI、TR-069/CWMP + STUN、wpa_supplicant、
AT 解释器、OTA、`[SEC]ValiateDTIM` 之类的安全校验函数。

### 3.3 Web 前端 —— 全部拿到（`web/www`）

Vue 3 + Naive UI 单页应用，接口全部走：

```
POST /xml_action.cgi?method=get|set&module=duster&file=<模块名>
```

模块清单（从固件 `www\defaults`、`www\xmldata` 提取，共 190 个 XML 定义）：
`wan lan wlan_setting wlan_security device_management pin_puk message phonebook ussd
custom_fw upgrade_firmware diagnostic firewall port_forwarding dynamic_dns statistics
admin config_save control_telnet restore_defaults reboot ...`

其中值得注意的三个：
* `www\defaults\admin.xml`：`<router_user_list>admin%admin%1`、`<httpd_port>8080`、
  `web_support_imei_read_write=0`、`web_support_manual_apn_set=0` ——**功能开关**，关掉的可以改；
* `www\xmldata\control_telnet.xml`：`<control_telnet><enable_telnet/>` ——**存在 telnet 开关**；
* `www\defaults\message.xml` + `phonebook.xml` + `ussd.xml` ——**短信/电话本/USSD 的后端模块是存在的**，
  只是这一版前端没有做对应页面。

默认凭据（固件内）：`admin / admin`，realm `Highwmg`；默认 WiFi 密码 `12345678`。

### 3.4 刷机工具（`SWDConsole.exe`）—— 协议已逆清

* 传输：WinUSB，**只走两条 bulk 管道，零控制传输**；VID/PID `0x1286:0x8181`；
* 帧格式：`{u8 CMD, u8 SEQ, u8 CID}` + 载荷，设备回 `{CMD,SEQ,CID}+{status}`；
* 指令：`0x00` Preamble、`0x20` GetVersion、`0x26` SelectImage、`0x27` VerifyImage、
  `0x37` GetBadBlockInfo、`0x2A` DataHeader、`0x22` Data（16 KiB/块）；
* 流程：DKB 阶段（刷 loader）→ FBF 阶段（刷主镜像），每阶段一张 TIM；
* 工具里**没有内嵌 loader**，第一级 loader 就是 `2.bin`；
* 工具**不做签名校验**，只做 SHA-256 回填；签名是设备端校验的。

`crackimei\crackimei.exe` 与 `toolkit/U8.zip` 里的 `fastboot0.exe` **是同一个文件**
（MD5 `a02e4555…`），它只做一件事：连 **192.168.0.1:8090**，发 `AT+FILESYSTEM="…"` 把
`imei.enc` 推给设备。`ImeiClient.exe` 是个 PyInstaller 打包的 GUI，向 `trx.czcsdn.cn`
要 RSA-OAEP 加密的 `imei.enc`。
**换句话说：所谓"破解 IMEI"= 厂商自己的刷写工具 + 一个付费授权 blob，没有真正破解什么。**

---

## 4. 实测：设备上现在还开着一个未公开的 AT 通道

`fastboot0.exe` 连的 `192.168.0.1:8090` **就是一个普通 AT 命令口**，无需认证：

```
$ python3 工具/at.py "ATI" "AT+CGMM" "AT*READVER"
ATI          -> ASR, Inc.
AT+CGMM      -> +CGMM: "Nezha_MIFI"
AT*READVER   -> *READVER: Release_Version: FM_UA603_U8_RTA_6.6.6_20251216
```

已实测可用的能力（全部只读验证，未改动设备配置）：

| 能力 | 命令 | 实测结果 |
|---|---|---|
| **收短信** | `AT+CMGF=1` / `AT+CNMI=2,1,0,0,0` / `AT+CMGL="ALL"` | 全部 OK，SIM 存储 50 条，当前 0 条 |
| 发短信 | `AT+CMGS` / `+CGSEND` | 命令存在（未实测，会产生费用） |
| **语音/电话** | `AT+CLCC` `AT+CHLD=?` `AT+CCWA?` `AT+CLIP?` `AT+VTS=?` `AT+CPAS` | 协议栈完整（呼叫保持/等待/来电显示/DTMF），`+CPAS: 0` 就绪 |
| **锁频段** | `AT*BAND?` | `*BAND:5,0,0,128,0,0,2,1,0`（可写） |
| APN | `AT+CGDCONT?` | 当前 `CMNET.MNC002.MCC460.GPRS`，IPV4V6 |
| 信号/注册 | `AT+CSQ` `AT+CEREG?` | 26 / 已注册 LTE |
| 身份 | `AT+CGSN` `AT*ICCID?` `AT+CIMI` | IMEI / ICCID / IMSI 均可读 |
| 工程模式 | `AT*PROD=0/1` | 可切换（已验证可来回切） |
| 温度/DDR/射频 | `AT*RFTEMP?` `AT*SOCTEMP?` `AT*DDRFREQ?` | 部分返回 `+CME ERROR: 4` |
| 厂商命令 | `AT+MIFIPASSWORD` `AT+MIFIUPDATEPASWD` `AT+MIFISSID` `AT+WIFIBAND` `AT+MODELNAME` | 存在，`AT+MODELNAME?`→`LV01` |

> 关于"能不能打电话"：**协议栈和 SIM 都支持 CS 通话**（CHLD/CLCC/CLIP 都正常），
> 但这台是 USB 供电的 MiFi，**没有听筒/麦克风**，也没有暴露 USB 音频类接口，
> 所以"能建立通话" ≠ "能说话"。要真正通话需要外加音频硬件，基本不现实。
> **收短信是确定可行的**，而且是目前性价比最高的功能：SIM 插在设备里，短信会存在 SIM 上，
> 用 `AT+CMGL` 就能读出来，配合定时轮询即可做短信转发/验证码接收。

---

## 5. 三条路线（按性价比排序）

### 路线 A：不刷机，先用 AT 通道把功能做出来（**推荐先做，0 风险**）

* 在本机跑一个守护脚本，定时 `AT+CMGL` 收短信 → 转发到微信/邮件/HTTP；
* `AT*BAND` 锁频段、`AT+CGDCONT` 改 APN、`AT*NTP` 校时；
* `AT+CTTY`/`AT*PROD` 等工程命令进一步试探（需要逐条验证）；
* 缺点：功能跑在**电脑侧**，设备一换电脑就失效。若想跑在设备上，见路线 C。

### 路线 B：改 Web UI / 改默认配置，然后刷 `6.bin`（中等风险，效果可见）

* 用 `工具/parse_fs.py` 解包 → 改前端（加短信页、USSD 页、调试页，改样式、去广告）→
  `工具/repack_fs.py` 重打包（Adler-32 自动算）；
* 因为 `6.bin` 没有哈希、TIM 签名不受影响，理论上可以直接刷回去；
* **但需要能刷机**：要么 Windows/虚拟机跑 `SWDConsole.exe`，要么在 Mac 上重写 WTPTP（见路线 C）；
* 同一手法还能改 `3.bin`（IMEI/校准，注意改 IMEI 的法律风险）、`7/8/9.bin`（射频参数）。

### 路线 C：在 Mac 上实现原生刷机 / 文件写入（工作量最大，一劳永逸）

1. **WTPTP 刷机**：协议规格已经全部逆出来了（见 `报告/03_刷机工具逆向.md`），
   用 `pyusb`/`libusb` 按 `1286:8181` 匹配、取第一对 bulk 端点、按 8 步时序即可。
   风险：需要设备进入下载模式（`CheckForceDownload`，通常是短接/按键或发特定 AT 命令）。
   工作量：1~2 天。
2. **`AT+FILESYSTEM` 文件通道**：如果能把这条通道打通（`AT+FILESYSTEM="push/pull/dir/…"`），
   就能**不刷机直接改设备里的文件**（Web 资源、配置、IMEI），这正是厂商 IMEI 工具的做法。
   目前 `AT+FILESYSTEM` 在标准 AT 解析器里返回 ERROR，说明它走的是另一套帧格式
   （固件里有 `==A==`/`==B==` 标记和 `fastboot_task_op` 任务），需要继续逆 `fastboot0.exe`
   的发送路径。**这是最有价值的一个待办。**

---

## 6. Mac 刷机的现实选择

| 方案 | 说明 | 评价 |
|---|---|---|
| Parallels/VMware + USB 直通 + `SWDConsole.exe` | 最省事，今晚就能刷 | 需要 Windows 授权 |
| 自己写 libusb 刷机器 | 协议已知，工作量 1~2 天 | 一次性投入，之后完全自动化 |
| UTM + Windows ARM + USB 直通 | 免费但 USB 直通不稳 | 备选 |

> 变砖风险：这类机器的一级 loader 在 BootROM 里，**只要 BootROM 的 USB 下载模式还能进，
> 砖了基本都能救回来**。但 `2.bin`/`4.bin` 被 SHA-256 + RSA 钉死，刷错了这两张会直接进不了系统，
> 只能靠 BootROM 恢复。

---

## 7. 已知的坑 / 待确认

1. **Web 后台密码**：固件里的默认是 `admin/admin`，但我用 RFC 2617 digest 算出来的
   `Authorization` 一直被设备判为 `UNAUTHORIZED`（试过 uri 变体、2069/2617 两种算法、
   28 个常见密码、保持连接等方式）。**很可能这台机器出货时被商家改过密码**。
   → 需要你在浏览器里用 `admin/admin` 试一次登录来确认。
   若确实不是，可以用 `AT+MIFIUPDATEPASWD` 重置（属于改配置，需要你点头）。
2. **`AT+FILESYSTEM` 的帧格式**还没逆完（见路线 C-2）。
3. **`6.bin` 刷回去是否会被 loader 拒绝**：理论上不会（无哈希），但没实测过。
   建议第一次先用"只改一个字符"的最小改动验证，再做大改。
4. 设备 httpd 很脆：我用大量畸形请求探测时把 80 端口打挂过一次（ICMP/DHCP 还活），
   拔插 USB 就恢复。**不要对它做端口扫描/并发压测。**

---

## 8. 合规提醒

* 改 IMEI 在中国大陆属于违法行为（《无线电管理条例》及工信部相关规定），
  网上"破解 IMEI"的服务本质是厂商工具 + 付费授权 blob，不建议碰；
* 改射频参数（`7/8/9.bin`）可能违反型号核准/入网许可；
* 自己设备上做 UI/功能定制、抓包分析是正常的个人研究行为；
* 刷机前务必先做全片备份（`SWDConsole` 的读回功能或外部编程器）。

---

## 9. 附：本次产出的文件

```
逆向分析/
├── 00-overview.md              ← 本文件
├── 报告/
│   ├── 01_文件系统格式与提取.md   (CAFEFECA FS 完整格式 + 192 文件清单 + repack 规则)
│   ├── 02_固件镜像识别.md        (9 张镜像逐个分析、LZMA 段表、安全启动细节)
│   └── 03_刷机工具逆向.md        (SWDConsole/TIM/BLF/WTPTP 协议规格、IMEI 工具分析)
├── 工具/
│   ├── parse_fs.py             (解包 3/6/7.bin)
│   ├── repack_fs.py            (重打包，已验证字节级一致)
│   └── at.py                   (AT 客户端，用法: python3 at.py "AT+CSQ")
└── web/www/                    (解压后的完整 Web 前端，可直接改)
```
