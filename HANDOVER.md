# 交接提示词（Windows · 继续改固件）

> 把下面整段复制给新的 AI 会话即可重建工作区。

```
你现在接手一个已完成的固件逆向项目，目标：在 Windows 上继续推进「修改 6.bin，修好设备自带的 Web UI」。

## 项目背景
- 设备：飞猫 U8（Flymodem U8）4G 随身 WiFi，芯片 ASR1803（Marvell PXA1802 衍生，刷机工具里叫 PXA1826），
  当前固件 FM_UA603_U8_RTA_6.6.6_20251216
- 系统是纯 RTOS（ThreadX + lwIP + Mongoose 3.0 Web 服务），不是 Linux，没有 OpenWrt 可刷
- 代码与报告在这里，先 clone 并通读：https://github.com/CentCord/u8-mifi-reverse
  至少读：README.md、docs/00-overview.md、docs/01-filesystem.md、docs/03-flashing-tool.md、docs/04-device-interfaces.md
- 厂商固件包不在仓库里。请先问我拿「解压后的 FU8_6.6.6 通刷包目录」的路径
  （里面应有 1.bin~10.bin、DTim.Primary/Recovery、SWDConsole.exe、RunSwd.bat、Driver/）
- 设备此刻插在这台 Windows 电脑上，地址 192.168.0.1

## 第一步：环境自检（全部通过再往下）
1. ping 192.168.0.1
2. curl http://192.168.0.1/            → 应 200 并返回 Flymodem 首页
3. TCP 连 192.168.0.1:8090 发 "AT\r\n" → 应回 OK（无认证的 AT 口）
4. python tools/at.py "ATI" "AT*CGMR"  → 应回 ASR, Inc. 与固件版本
任何一步不通先停下排查。设备的 httpd 很脆，挂了就断电重插 USB（不要压测）。

## 已知事实（不用重新验证）
- 9 个分区：TIMH/OBMI/RBLI/OSLO/GRBI/WEBI/WIFI/RFBN/MADC
- 2.bin(OBM 引导) 与 4.bin(主固件) 被 SHA-256 钉死，且 4.bin 的哈希在 RSA-2048 签名的 DTIM 里
  → 这两个绝对不能改
- 6.bin = WEBI，flash 地址 0x430000，大小 0x7EBB4，就是 Web 根目录，**没有任何哈希**
  → 可以改并回刷，TIM 的 RSA 签名依然有效
- 6.bin 是私有文件系统：FE CA FE CA 魔术 + Adler-32(范围 [0x08, DADADADA 结束标记)) + 0x88 字节记录头
  (u16 tag / u16 0xCAFE / u24 len / u8 flags / char name[0x80] 反斜杠路径) + payload(4 字节 FF 对齐) + DA DA DA DA
  tools/parse_fs.py 解包、tools/repack_fs.py 重打包，已验证可字节级还原原镜像
- 要修的 bug：设备 httpd 只能发出 ≤128KB 的资源（只回响应头就断连），
  而前端 vendor 包 static/js/.pnpm.js 解压后 854,420 字节 → 网页永远停在 Flymodem 加载页
- 刷机：先跑 Driver/Windows/DrvInstaller_x64.exe 装驱动；设备关机后插 USB；
  SWDConsole.exe -f 10.bin -n 1 -t 120（看到 please plug in USB device 时插设备）
  协议细节见 docs/03-flashing-tool.md

## 任务：先做实验 A
A. 把 .pnpm.js 以「不压缩」形式存进文件系统（现在它是 LZMA-alone、8MB 字典）。
   如果 128KB 限制来自 LZMA 解压缓冲区，改成 raw 存储就可能直接绕过。
   步骤：parse_fs.py 解包 → 把该记录换成 854,420 字节原始数据（去掉 .lzma 后缀）→ repack_fs.py 重打包
   → 只刷 6.bin → 验证。
B. 如果 A 不行：把 .pnpm.js 切成 ≤120KB 的分片，并改 index.html / index.js 的加载方式
   （它是 ES module vendor chunk，切分时必须保证 import 关系正确）。

## 验证方法
刷完执行 curl -o pnpm.js http://192.168.0.1/static/js/.pnpm.js，
确认能完整收到 854,420 字节（不是 0 字节、不是提前断连），然后浏览器打开 http://192.168.0.1/
应能看到登录页并用 admin/admin 登录成功。

## 硬性约束
- 不要碰 2.bin / 4.bin（改了必砖，且无法重签名）
- 不要做任何 IMEI 相关改动（违法）
- 每次只改一个变量；刷之前先整片备份 flash
- 不要对设备做并发压测/端口扫描；它挂了断电重插即可
- 刷完如果页面仍打不开，先确认是不是 128KB 限制以外的原因（比如 CSS/JS 的 Content-Type）
```
