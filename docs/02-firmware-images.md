# Flymodem / 飞猫 U8 (Marvell PXA1826) — firmware image identification

Source dir: 解压后的 `FU8_6.6.6_新方案通刷版本/`（厂商固件包，本仓库不包含）
(files copied read-only to `/tmp/fw-img/`; all work products in `/tmp/fw-img/`)

SoC: **Marvell PXA1826** ("Wukong"/"Nezha"/"Falcon" platform family)
Flash: **SPI-NOR, 128 KiB blocks, 32 MiB** (`Max_OTA_Image_Size = 0x2000000`)
DRAM: DDR3, **128 MiB** per `2.bin` ("DDR size: 128MB"), configured to 1066/533 MHz by the
DDR2 init script in `1.bin` / `10.bin` (CS0 map value `0xC0100200 = 0x06090001`).
Flashing tool: Marvell `SWDConsole.exe` + BLF (`10.bin`), 9 images, `Trusted = 1`.

---

## 1. Summary table

| file | what it is | arch / format | flash addr | load addr | size | key evidence |
|------|-----------|---------------|-----------|-----------|------|--------------|
| `1.bin` | **TIM header for the whole flash** = BootROM/OBM boot descriptor: flash layout, 6 image records w/ SHA-256, reserved-data block (UARTID/LTWS/TRFU/FUSE), consumer-ID, DDR2 init script | raw struct, `HMIT`+`Sky!` magic | 0x00000000 | 0xD1000000 (BootROM SRAM) | 4 700 (0x125C) | `HMIT`@0x04, `0x5350491B`@0x28, nimg=6@0x2C, SHA-256 of `2.bin` matches entry@0x98 |
| `2.bin` | **OBM** (2nd-stage bootloader / FDL, "OBM DONE JUMP TO CP IMAGE"). USB download, TIM/DTIM/IMAP verification, RSA, LZMA/LZO decompress of CP+DSP, PMIC/charger/OLED, OTA/TR-069 FOTA, SPI-NOR driver | ARMv7 **ARM mode**, entry 0x07800060, linked 0x07800000 | 0x00006000 | 0x07800000 | 86 740 (0x152D4) | ARM vector table @0x00, `DetermineOperatingMode`@0x11E3C, `[SEC]ValiateDTIM`@0x12F25, `Jun 12 2025 - 04:04:22`@0x12B31 |
| `3.bin` | ⚠ **not code** — FE CA FE CA container holding `IMEI.bin`, `MEP.bin`, `WlanCalData_ext.conf` (identity + WLAN calibration partition). BLF/`1.bin` *label* this slot `RBLI` | FE CA FE CA FS | 0x00020000 | 0x07C4F000 (per BLF) | 65 536 | `feca feca`@0, `IMEI.bin`@0x1C, IMEI `<厂商模板IMEI>`+'Marvell000SA0067'@0x20+, `WlanCalData_ext.conf` |
| `4.bin` | **OSLO = the main firmware**: ARM/Thumb-2 RTOS image = LTE PS/CP stack (PDCP/RRC/MAC/NAS/GPRS) **+** the MiFi application (Mongoose 3.0 web server, CGI, TR-069/CWMP+STUN, WLAN/WPA supplicant, AT interpreter, OTA). 9 LZMA streams | ARMv7 **Thumb-2** (entry in ARM mode), entry 0x0661067C, linked 0x06000000; the 9 streams expand to 0x06002000…0x0688B29C (+ AREMAIN), ≈4.9 MiB of the ≈8.6 MiB span reserved by the table | 0x00040000 | 0x06000000 | 2 560 000 (0x271000) | `QSPINh`@0x0C, `RTIMD`@0x18, `LOAD_TABLE_SIGN`@0x17C4, `RW_CPZ_*`@0x1838, 9× LZMA props `5d 00 00 10 00` @0x2000/0x59000/0x70000/0x94000/0xAC000/0x115000/0x18A000/0x1DB000/0x262000 |
| `5.bin` | **GRBI = LTE L1 / PHY firmware for the "Falcon" baseband core** (`MtuSleep.c`, `LteTxDfe.c`, `LteCeConfig.c`, `Emacsf.c`). Not ARM — custom DSP ISA. 4 LZMA streams in an `AMZL` container | `AMZL`(=LZMA reversed) header + raw LZMA1, 4 segs → 2 121 266 B | 0x00360000 | 0x07E40000 | 819 200 | `AMZL`@0, seg table @0x88 (0x1000/0x4E000/0x94000/0xAE000), `FALCON_LW_M13_A0_AUOFF_MSA_1.057.072, 9.7.2024 10:16` |
| `6.bin` | **WEBI = web/UI read-only filesystem** (`www\index.html.lzma`, `www\defaults\*.xml`, `www\data\*_apn.txt`, `www\xml_action.cgi`, `www\access.htdigest`) | FE CA FE CA FS, mixed LZMA members | 0x00430000 | n/a (0xFFFFFFFF) | 519 092 | `feca feca`@0, `www\access.htdigest`@0x1C, 190 file names, ~8.0 entropy 56 KiB–460 KiB |
| `7.bin` | **WIFI = WiFi calibration/NV partition** for the Marvell 88W8xxx FEM | FE CA FE CA FS, one compressed member | 0x004B0000 | n/a | 65 536 | `feca feca`@0, `fmacfw_calib_8800dc_h_u02.bin`@0x1C, entropy 8.0 for first 40 KiB, 0 afterwards |
| `8.bin` | **RFBN = RF front-end / FEM + RF-API config blob** (used by the L1 at 0x07A00000) | **LZMA1 "alone"**, 13-byte header @0, → 32 768 B | 0x004D0000 | 0x07A00000 | 3 132 | `5d 00 00 10 00 | 00 80 00 …` = props 0x5D, dict 1 MiB, out 0x8000; `file` says "LZMA, non-streamed, size 32768" |
| `9.bin` | **MADC = Falcon RF/ADC calibration tables** + modem version stamp | raw data (no code) | 0x00570000 | n/a | 65 536 | `FALCON_LWG_M13_A0_MSA_1.028.005, 7.2.2021 10:33`@0, int16 tables 0x0C4–0x9580, `0xFF` tail |
| `10.bin` | **BLF** flashing-tool config (INI text, GBK) — authoritative flash map, DDR init, reserved data, image list, key/signature policy | text | – | – | 14 504 | `[BLF_Version]`, `Processor_Type = PXA1826`, `Number_of_Images = 9` |
| `DTim.Primary` | **signed TIM for the primary slot** (image `TIM1` @0x580000): hashes `OSLO`=`4.bin`, plus an `ENCK` 2048-bit signature block | TIM struct | 0x00580000 | – | 1 656 | entry0 `TIM1→OSLO`, entry1 `OSLO` hash `998360b6…` == SHA-256(`4.bin`) ✔ |
| `DTim.Recovery` | signed TIM for the recovery slot (`TIM2` @0x590000) — empty/unused in this build | TIM struct | 0x00590000 | – | 1 560 | `feca`-free; `2MIT`@0x38, numimages=1, no hash |
| `DKB_timheader.bin` | "DKB" TIM (debug/key block) — 2 images, same layout as `1.bin`, no image hashes | TIM struct | – | – | 4 316 | `HMIT`+`IBKD`(=DKB rev)@0x38, `SWD.log`: "Parse DKB Tim image … Number of Images: 2" |

**No Linux, no Android, no U-Boot, no busybox, no filesystem like ext4/UBIFS, no ADB, no telnetd/ssh.**
This device is a **pure RTOS design**: ThreadX + Marvell OSA on the ARM core(s), a Falcon DSP
for L1, and a small embedded web server (Mongoose 3.0) with CGI reading the `www\` tree from `6.bin`.

---

## 2. Complete flash map (from `10.bin` `[Image_List]`, cross-checked against `1.bin` and `DTim.*`)

| # | Image ID (BE-ASCII) | on-disk tag | flash entry | load addr | type | erase/part size | file | file size |
|---|--------------------|-------------|-------------|-----------|------|-----------------|------|-----------|
| 1 | `0x54494D48` TIMH | `HMIT` | 0x00000000 | 0xD1000000 | RAW | – | 1.bin | 0x125C |
| 2 | `0x4F424D49` OBMI | `IMBO` | 0x00006000 | 0x07800000 | RAW | – | 2.bin | 0x152D4 |
| 3 | `0x52424C49` RBLI | `ILBR` | 0x00020000 | 0x07C4F000 | RAW | 0x10000 | 3.bin | 0x10000 |
| 4 | `0x4F534C4F` OSLO | `OLSO` | 0x00040000 | 0x06000000 | LZMA | 0x320000 | 4.bin | 0x271000 |
| 5 | `0x47524249` GRBI | `IBRG` | 0x00360000 | 0x07E40000 | LZMA | 0x0D0000 | 5.bin | 0x0C8000 |
| 6 | `0x57454249` WEBI | `IBEW` | 0x00430000 | – (0xFFFFFFFF) | RAW | 0x080000 | 6.bin | 0x7EBB4 |
| 7 | `0x57494649` WIFI | `IFIW` | 0x004B0000 | – (0xFFFFFFFF) | RAW | 0x020000 | 7.bin | 0x10000 |
| 8 | `0x5246424E` RFBN | `NBFR` | 0x004D0000 | 0x07A00000 | LZMA | 0x010000 | 8.bin | 0xC3C |
| 9 | `0x4D414443` MADC | `CDAM` | 0x00570000 | – (0xFFFFFFFF) | RAW | 0x010000 | 9.bin | 0x10000 |
| – | `0x54494D31` TIM1 (PRIMARYIMAGE) | – | 0x00580000 | – | – | – | `DTim.Primary` | 0x678 |
| – | `0x54494D32` TIM2 (RECOVERYIMAGE) | – | 0x00590000 | – | – | – | `DTim.Recovery` | 0x618 |
| – | `TRFW` magic block | `WFRT` | 0x005A0000 | – | – | – | (`[Reserved_Data] TRFU`) | – |

Unallocated holes: **0x004E0000–0x00570000** (576 KiB, right after RFBN) and everything ≥ 0x005B0000.
`Skip_Blocks_Number`/`Erase_All_Flash`/`AB_System` = 0/0/0 in the BLF (no A/B slots in the flasher config).

### Container conventions (important for patching)

* **4-char tags/IDs are stored byte-reversed.** All ASCII IDs are big-endian multi-char constants
  written little-endian, so `TIMH` appears on disk as `HMIT`, `OBMI` as `IMBO`, `LZMA` as `AMZL`,
  `OSLO` as `OLSO`, `DDR1` as `1RDD`, `UART` as `TRAU`, `FUSE` as `ESUF`. This is why strings look
  "backwards"; it is not encryption.
* **TIM entry** (`1.bin`, `DTim.*`): 0x60-byte record
  `{u32 id, u32 next_id, u32 flash_addr, u32 load_addr, u32 size, u32 size2, u32 hash_len,
    u8 sha256[32], pad}` — `hash_len = 0x20` when the image is hash-pinned, `0` otherwise.
* **LDT (load-data table)** in `4.bin` @0x1A38: 16-byte records `{char name[12], u32 value}`,
  `0xBAD0DEAD` = "unset". Only `CP_EXEC` is filled (`0x06000000`).
* **Sentinel `0xBAD0DEAD` (bytes `ad de d0 ba`)** ends regions in `4.bin`/`3,6,7.bin` headers.

---

## 3. Per-file detail

### 3.1 `1.bin` — TIMH (flash descriptor, 4 700 B)

```
0x000  00 04 03 00  "HMIT"  ver=0x00000001  issue_date=0x20091029  "Sky!" (=OEM_UniqueID 0x21796B53)
0x020  ff ff ff ff ff ff ff ff
0x028  1b 49 50 53            Boot_Flash_Signature 0x5350491B   (= "IPS\x1b"; matches BLF)
0x02C  06 00 00 00            Number_of_Images = 6
0x034  b8 0c 00 00            -> offset of the reserved-data / DDR script area
0x038  6 × 0x60-byte image records                (0x038,0x098,0x0F8,0x158,0x1B8,0x218)
0x278..0x11C0  reserved-data block + full DDR2 init script
0x11C0..0x125C 156 B high-entropy trailer (checksum/signature)
```

Image records (verified programmatically):

| rec | id → next | flash | load | size | SHA-256 pinned? |
|-----|-----------|-------|------|------|------------------|
| 0 | `TIMH`→`OBMI` | 0x00000000 | 0xD1000000 | 0x125C | no (zero hash) |
| 1 | `OBMI`→`RBLI` | 0x00006000 | 0x07800000 | 0x152D4 | **yes – `d1d7b1b5…3610e3dc` == SHA-256(`2.bin`) ✔** |
| 2 | `RBLI`→`GRBI` | 0x00020000 | 0x07C4F000 | 0x10000 | no |
| 3 | `GRBI`→`RFBN` | 0x00360000 | 0x07E40000 | 0x0D0000 | no |
| 4 | `RFBN`→`MADC` | 0x004D0000 | 0x07A00000 | 0x10000 | no |
| 5 | `MADC`→`END` | 0x00570000 | – | 0x10000 | no |

Note the boot chain **skips OSLO/WEBI/WIFI** — `4.bin` is reached through `DTim.Primary` (see 3.9),
and WEBI/WIFI are data partitions never loaded to RAM.

Reserved-data / DDR section (mirrors `10.bin` `[Reserved_Data]` + `[Extended_Reserved_Data]`
verbatim, so the BLF is a lossless text view of this blob):
`UARTID` (Port = 0x4646 "FF", Enabled=1), `LTWS` (LWG only = 3), `TRFU` (Enabled=1,
Flash_Address=0x5A0000, Magic=0x54524657), `FUSE` (Enabled=1), `Consumer_ID` (CID=`TBRI`,
PID=`DDR1`), then ~9 KiB of `DDR_Initialization` register writes (`0xD4xxxxxx`, `0xC0100xxx`,
`0xC0140xxx`, `0xC0150xxx`) and `PP_WRITE` product-point training triples, ending ~0x11C0.
The DDR script sets **PLL 1066 MHz**, DIV2 533 Mbps, then re-runs at 1066, and does read-gate
training; the BLF comments it (`;set BUCK1 0.9V`, `;PLL 1066`, `;DDR_VREF`, …).

### 3.2 `2.bin` — OBM bootloader (86 740 B, ARM, load 0x07800000)

* Vector table @0x00 (`b`, `b`, `b`, `b`, `b`, `nop`, `b`, `b`) → reset vector branches to **0x07800060**.
  0x40–0x5C holds the relocated vector targets (`0x07800060, 0x0780AEDC, 0x0780AD68, 0x0780AD6C,
  0x0780AEC0, 0x0780027C, 0x0780AD70`) — i.e. the image is position-dependent at 0x07800000 and
  re-installs its vector table.
* 0x60: `ldr r2,[0x19C]` (=0x07800038) / `str sl,[r2]`, then CP15 cache+MMU ops
  (`mcr p15,0,r0,c7,c5,6`, `c1,c0,0`, `c1,c0,1`), then `bl 0x460` → C startup.
* Strings (file offsets): `DetermineOperatingMode` 0x11E3C, `SetupEnvironment` 0x11E70,
  `CheckForceDownload` 0x1231C, `GpioSetDirection` 0x1234C, `jpu_write_bits` 0x12360,
  `lcdc_write_bits` 0x12370, `pmu_write_bits` 0x12380, `ADCForPM803DeInit` 0x122F8,
  `emac_set_io_power_domain` 0x11E54, `"0123456789abcdef"` 0x11E84.
* Boot/download logic: `Force USB download` 0x12AC5, `User force download` 0x12AD9,
  `NezhaC/Falcon MIFI` 0x12B1D, `Jun 12 2025 - 04:04:22` 0x12B31, `Core Is Ca7` 0x12B86,
  `Core Is CR5` 0x12B93, `Project is DKB` 0x12BA0, `Project is MIFI` 0x12BB0,
  `PMIC:PM802S` 0x12BEC, `Allow to boot up` 0x134A0, `Silent Reset Boot` 0x130A6.
* Image loading: `[DSP]decompress from [0x%.08x] to [0x%.08x]` 0x12D64,
  `lzop cpmpressed image` 0x12D1B, `lzma cpmpressed image` 0x12D33,
  `RW_CPZ_` 0x12E5F, `Region CPZ struct detected from LDT` 0x12E67,
  `skip region decompress as no RW_REGION_COMPRESSED_ADDR detected` 0x12EB9,
  `LZMA_Decompress start here.........` 0x135CD + its 9 error strings,
  `Start decompress CP` 0x1311A, `Start decompress DSP` 0x1312F,
  `** OBM DONE JUMP TO CP IMAGE` 0x12CEB, `** OBM DONE JUMP TO UPDATER IMAGE` 0x1262A.
* Secure boot: see §5.
* HW init tables: PMIC "Guilin/GuilinLite" register dumps 0x144C2–0x14A20
  (`GuilinLite: flymodem` 0x14A3C — vendor customisation!), MFP/GPIO tables 0x14C30–0x152BF,
  SPI-NOR chip table 0x14373–0x14494 (`MX25U25643G`, `W25Q256JW`, `GD25LQ256C`, `XT25Q128D`, …,
  3/4-byte addressing, QE/QPI handling), DDR size detect 0x1399B (`128MB/64MB/32MB`).
* Clock table strings: `DDR -> 533M/1066M/366M/266M`, `cpcore -> 208M/312M/416M/624M/832M`,
  `AXI -> 208M` — the *CP core* has its own clock domain, i.e. OBMI boots a second ARM core.

### 3.3 `4.bin` — OSLO, the main firmware (2 560 000 B container)

Layout of the container:

| range | content |
|-------|---------|
| 0x0000–0x0007 | ARM veneer: `nop; ldr pc,[pc,#-4]; .word 0x0661067C` → **entry point 0x0661067C** |
| 0x000C | `"QSPINh"` flash-image magic; 0x0018 `"RTIMD"` (image-table magic) |
| 0x1200–0x12B0 | platform/product ID table: `MMIFI(0) MIFI3(1) MIFI4(2) MIFI5(3) MINSYS(4) ZMIFI(5) TPLIN(7) TIGX(8) GNSS(9)` and host-interface table `SHM(0) HSIC(1) HSI(2) SPI(3) NONE(4)` — **selects which variant of the image/board is booted** |
| 0x1600–0x1640 | second veneer + `"CCCC"` + `0xBAD0DEAD` filler + value `0x08000000` |
| 0x17C4 | `"LOAD_TABLE_SIGN"` + `0xBAD0DEAD` (start of the LDT) |
| 0x183C–0x195C | **9 × 32-byte `RW_CPZ_*` region descriptors** (see below) |
| 0x1A38–0x1BD8 | LDT name/value records: `CP_EXEC`=**0x06000000**, `CP_LOAD`, `IMG_END`, `BIN_SIZE`, `DSP_BEGIN`, `DSP_END`, `RF_ADDR_Z2`, `RF_ADDR_A0`, `RD_BEGIN`, `RD_END`, `APN_BEGIN`, `APN_END`, `FOTA_PRM_S/_E`, `UPDATER_S/_E`, `FOTA_PKG_S/_E`, `NVM_BEGIN/_END`, `F_A_START/_END`, `F_B_START/_END`, `DDR_RO_ADD`, `DDR_RO_LEN` (all values `0xBAD0DEAD`=unset except CP_EXEC) |
| 0x2000–0x271000 | **9 concatenated LZMA1 streams**, no per-stream header beyond the 13-byte LZMA "alone" header |

`RW_CPZ_*` table (`{name[16], dest, dest2, comp_size, cumulative_off}`) — the 4th word equals the
running sum of the previous sizes, and `file_offset = word4 + 0x2000`; this is exactly how the
loader in `2.bin` finds each stream:

| # | name | dest (RAM) | comp size | file off | decompressed |
|---|------|-----------|-----------|----------|--------------|
| 0 | `RW_CPZ_1CODE_PS` | 0x06002000 | 0x057000 | 0x002000 | 787 288 (0xC0358) |
| 1 | `RW_CPZ_2CODEPSB` | 0x060E2000 | 0x017000 | 0x059000 | 144 364 (0x233EC) |
| 2 | `RW_CPZ_3CODEPSC` | 0x061C2000 | 0x024000 | 0x070000 | 252 176 (0x3D910) |
| 3 | `RW_CPZ_4CODEPSD` | 0x062C2000 | 0x018000 | 0x094000 | 159 160 (0x26DB8) |
| 4 | `RW_CPZ_6CODE_AP` | 0x063A2000 | 0x069000 | 0x0AC000 | 850 384 (0xCF9D0) |
| 5 | `RW_CPZ_7CODE_NT` | 0x064A2000 | 0x075000 | 0x115000 | 924 752 (0xE1C50) |
| 6 | `RW_CPZ_8CODE_PL` | 0x06592000 | 0x051000 | 0x18A000 | 638 380 (0x9BDAC) |
| 7 | `RW_CPZ_9CODEPLB` | 0x06772000 | 0x087000 | 0x1DB000 | 1 151 644 (0x11929C) |
| 8 | `RW_CPZ_AREMAIN` | 0x0688B29C | 0x00F000 | 0x262000 | **no end-of-stream marker** (file ends exactly at 0x271000); ≥314 KB recovered before the decoder over-runs. Starts exactly where CPZ_9 ends; its 2nd table word 0x0689E43C = start+0x131A0 is probably the intended end |

All streams use LZMA1 props `0x5D` (lc=3, lp=0, pb=2), dict 1 MiB, 13-byte "alone"-style header
(`5d 00 00 10 00` + 8-byte size). **Warning:** the declared uncompressed size in those headers is
*not* reliable (e.g. seg0 declares 0x9CF6C but actually inflates to 0xC0358) — the loader evidently
ignores it and relies on the end marker. `lzma.decompress(..., FORMAT_ALONE)` works and stops at the
marker.

Decompressed content = one image linked at 0x06000000. Entry (0x0661067C, inside seg 6
`RW_CPZ_8CODE_PL` at seg offset 0x7E67C) is classic ARM startup:
`nop; msr cpsr_c,#0xD3; b +0x80` (SVC mode, IRQ/FIQ off).

What is inside (segment, file offset in decoded blob, RAM address):

| evidence | seg | off | RAM |
|---|---|---|---|
| `EPDCP: received SIG_ECPDCP_RELEASE_REQ` (LTE PDCP) | 0 | 0x1BF4 | 0x06003BF4 |
| `emacul.c`, `emacdl.c`, `emacra.c`, `lterlc.c`, `lterlcam.c` (LTE MAC/RLC) | 0 | 0x7EB4, 0x6578 | 0x06009EB4, 0x06008578 |
| `rrcdsutils.c`, `VsimFileSystem` (RRC, virtual SIM) | 1 | 0x12E0, 0x3928 | 0x060E32E0, 0x060E5928 |
| `w:\3g_ps\rls\tplgsm\modem\psnas\ab.mod\lib\src\abgp_fnc.c` (build path, Windows) | 2 | 0x9DC | 0x061C29DC |
| `sac_shell_engine.c`, `sacMmStartRssiTimer`, `AT*SELECTVSIM` (SIM/CI layer) | 3 | 0x41C | 0x062C241C |
| `BIP-%s bindChannel:%d,cid:%d`, `STK_SendDataUdpClient` (SIM Toolkit / BIP) | 4 | – | 0x063A2xxx |
| `cwmp:GetParameterValuesResponse`, `urn:dslforum-org:…`, SOAP/XML | 4 | 0x92E4 | 0x063AB2E4 |
| `[tr069]Get parameter value`, 345 `tr069` hits | 4 | many | 0x063A–0x063F |
| `Server: Mongoose/3.0`, `HTTP/1.1 200 OK`, `Content-Type: text/html` | 4 | 0x57C69 | 0x063F9C69 |
| `www\index.html`, `www\defaults\admin.xml`, `www\access.htdigest`, `login.cgi`, `index.html,index.htm,index.cgi` | 4 | 0x532EC/0x57AB4 | 0x063F52EC |
| CGI env: `REQUEST_URI=`, `QUERY_STRING=`, `SERVER_PROTOCOL=HTTP/1.1`, `.lzma` static-file support | 4 | 0x51098 | 0x063F3098 |
| `[STUN]` (49 hits) — NAT traversal for TR-069 | 4 | – | 0x063A+ |
| `Invalid RSA signature format`, `Verifying the RSA/SHA-1 signature %s`, `rsa_pkcs1_verify returned -0x%0x` | 4 | 0x3DA40 | 0x063DFA40 |
| `IASR[download]  RSA image, always mark to pass`, `[SEC]…` | 4 | 0x3F100 | 0x063E1100 |
| `[SD Upgrade][Fatal Error] signature check failed %d` | 4 | 0x3E1B6 | 0x063E01B6 |
| `osa_tx_init.c`, `osa_tx_run.c`, `OsaMsgQSend`, `Tx Status 0x%x, OSA Status 0x%x` (ThreadX OSA) | 5 | 0xB4, 0x11CC | 0x064A20B4 |
| `20111210_WUKONG_MIFI3_056_version` (platform/version tag) | 5 | 0x6DE00 | 0x0650FE00 |
| `AT+CFUN`, `+CMEE: %d`, operator table incl. `AT&T`, `TelenorS`, `3 AT`, `CHN-…` | 5 | 0x3C08C | 0x064DE08C |
| `[aic]sdio_readb … aic_sdio_set_block_size` (SDIO WiFi/bus driver) | 7 | 0x24xxx | 0x0679+ |
| `Exception - FatalError`, `PrefetchAbort`, `EE LOG: Save stack context`, `com_%s.bin`, `[AT %.8X]` (crash/exception logger) | 7 | 0x80, 0xFFF9 | 0x06772080, 0x06781FF9 |
| `wpa_supplicant`, `RSN: Derive PMKID using HMAC-SHA-1`, `WPS: KDK` (WPA supplicant) | 7 | 0x3AFF3, 0x669DC | 0x067ACFF3, 0x067D89DC |
| `tcp_process_refused_data`, `tcp_recv_null` (**lwIP**) | 5/7 | – | – |
| `PMIC_Guilin_Configure_Marvell_LMIFI_V5R0`, `get_flymodem_card_version` (vendor) | 6 | 0x80FC, 0x877CC | 0x0659A0FC, 0x066197CC |
| `asr-ril.h`, `persist.radio.smsonly`, `AT+CEREG`, `sys.lte.mode`, `duallink` | 6 | 0x1324 | 0x06593324 |
| TLS 1.2 cipher list + `SHA-256`/`ECDSA`/`RSA` tables (mbedTLS-style) | 4 | 0xCE7AA | 0x064707AA |
| `-----BEGIN RSA PRIVATE KEY-----` (+ `EC PRIVATE KEY`, `PRIVATE KEY`) | 4 | 0xA00B8 | 0x064420B8 |

**Correction on that last one:** those PEM strings are only the **PEM header lookup table** of the
crypto library (neighbouring bytes are code/pointers, no base64 body). **No private key is embedded.**
Verified by dumping ±1 KiB around 0xA00B8.

`MIFI*/MINSYS/ZMIFI/TPLIN/TIGX/GNSS` + `SHM/HSIC/HSI/SPI/NONE` at 0x1200 is a **product-variant
selector table** — very likely the thing to look at if the goal is to re-target the firmware for a
different U8 hardware revision.

### 3.4 `5.bin` — GRBI, Falcon L1 firmware (819 200 B)

```
0x0000  "AMZL"   ( = "LZMA" byte-reversed )
0x0004..0x0087  zeros
0x0088  4 × 0x30-byte segment records {u32 id, u32 off, u32 size, 0, u32 off_dup, 0...}
         id0 off=0x001000 size=0x04D000
         id1 off=0x04E000 size=0x046000
         id2 off=0x094000 size=0x01A000
         id3 off=0x0AE000 size=0x013000
0x0C1000..0xC8000  zero/0.3-entropy padding
```
Each segment is a raw LZMA1 stream with a 13-byte "alone" header (`5d 00 00 10 00`, dict 1 MiB).
Decompressed with `FORMAT_RAW` (the declared sizes are again unreliable/ignored):

| seg | file off | comp | out |
|---|---|---|---|
| 0 | 0x001000 | 0x4D000 | 993 532 |
| 1 | 0x04E000 | 0x46000 | 620 154 |
| 2 | 0x094000 | 0x1A000 | 340 589 |
| 3 | 0x0AE000 | 0x13000 | 166 991 |

Total 2 121 266 B at load address 0x07E40000 (→ up to ~0x08046000, i.e. it does not fit a strictly
128 MiB window; either the DDR is 256 MiB in this build or the top constant references are aliases —
worth confirming on hardware).

Content is **not ARM**: the byte stream decodes as a custom DSP ISA (dense 16/32-bit instructions,
no ARM prologues). Seg 0 carries the debug/version strings:
`FALCON_LW_M13_A0_AUOFF_MSA_1.057.072, 9.7.2024 10:16`, `LteIcsRequestHandle.c`, `LteL1Schedule.c`,
`LteTtiSchedule.c`, `LteTxDfe.c`, `LteDigRf4Config.c`, `LteUlHarqCtrl.c`, `LteCeConfig.c`,
`LteSibSchedule.c`, `Emacsf.c`, `MtuSleep.c`, `V:\lte_fw\DlPath\Ce\src\LteCeConfig.c`,
`V:\lte_fw\DlPath\Cch\src\LteDciParseCtrl.c` → LTE L1 (scheduler, TX DFE, channel estimation, HARQ).
So **GRBI = the "Falcon" baseband DSP image**, and `2.bin`'s "[DSP]decompress" path is what loads it.

### 3.5 `8.bin` — RFBN (3 132 B → 32 KiB)

`file` is right: **LZMA1 "alone"** (13-byte header, `props=0x5D`, `dict=0x00100000`,
`usize=0x8000`), stream begins at offset 13. `lzma.decompress(data, FORMAT_ALONE)` → 32 768 bytes.
Decoded content:

```
0x0000  u32 table: 0x1C0, 0x4406, 0x55A8, 0x5670, 0x5738, 0x5800, 0x58C8, 0x5990, 0x5A58
0x0080  46 42 a2 11 c8 00 c8 00 ...       (0x11A24246 = "FB\xa2\x11" — board/RF tag)
0x00C0  02 00 00 00 86 62 34 01
0x00CC  "FalconSC_MA805_1803SC_DKB_V1R0_RFAPI_v5.53d_FEM_v5.45_RC15_RFVersion"
0x011C  "admin@DESKTOP-1PQVSQN"                     <- build machine / user
0x013C  "Wed Jul 31 11:09:15 2024"                  <- build timestamp
```
i.e. the **RF front-end / FEM tuning + RF-API configuration** (per-board RF calibration keys), not code.

### 3.6 `9.bin` — MADC (65 536 B, raw)

```
0x0000  "FALCON_LWG_M13_A0_MSA_1.028.005, 7.2.2021 10:33"   (0x31 bytes, NUL padded)
0x00C4  int16 table  40a0 50a0 50b0 50b0 60b0 60c0 70c0 ... (PA/gain index ladder, 60+ entries)
0x0400-0x9580  calibration coefficient arrays (int8/int16: 0x02/0x03/0x04 gain steps, 0x0B55,
              0xC4F1, 0x00F0, 0x00CD patterns; per-band/per-channel tables repeated 8× at 0x100-0x2900)
0x9500-0xFFFF  0xFF (erased flash)
```
No code, no pointers — a pure **RF/ADC calibration partition** with a Falcon version stamp.
Version `1.028.005` (2021) vs the L1's `1.057.072` (2024) — the cal data was *not* re-generated for
the newer L1, which is normal (RF cal is per-board/per-PCB).

### 3.7 `6.bin` / `7.bin` / `3.bin` — FE CA FE CA containers (other agent's scope, summary only)

First 0x1C bytes are a header (`feca feca`, `0x1019`, zeros, a `fe ca`-tagged size field); the first member name always starts at 0x1C.
Members are stored either plain (text/XML) or LZMA-compressed (entropy 8.0 regions, e.g.
`0x00DDF0 "www\index.html.lzma"`).

* `6.bin` (WEBI): 190 file names, root `www\` — `index.html(.lzma)`, `defaults\*.xml` (acs, admin,
  firewall, lan, wan, wlan_*, upgrade_firmware, webdav_management, …), `data\2..7_apn.txt`,
  `data\mtu.txt`, `xmldata\*.xml`, `xml_action.cgi`. **This is the UI/logic you can change without
  touching any signed code.**
* `7.bin` (WIFI): one member `fmacfw_calib_8800dc_h_u02.bin` (Marvell 88W8xxx FullMAC calibration).
* `3.bin`: members `IMEI.bin` (IMEI `<厂商模板IMEI>`, OEM `Marvell000SA0067`, rest `'U'`-padded =
  "leave unchanged" fill used by Marvell NV tools), `MEP.bin`, `WlanCalData_ext.conf`, plus a text
  config block (`00 40 4C 0D …`). **It contains no ARM code and no bootloader** — see §6 caveat.

### 3.8 `DTim.Primary` / `DTim.Recovery` — the signed image descriptors

`DTim.Primary` (1 656 B, primary slot `TIM1` @0x580000):
```
0x000  HMIT  ver 1  date 0x20091029  "Sky!"
0x028  0x5350491B   0x02C count=2
0x038  entry0: TIM1 -> OSLO   flash 0x00580000 load -  size 0x678  hash_len 0   (self)
0x098  entry1: OSLO -> END    flash 0x00040000 load 0x06000000 size 0x320000
              hash_len 0x20  SHA-256 = 998360b6bcab32224fde7ba5a2f78d15824c9b80b6978b1bcdf79a601b17d3bc
              == SHA-256("4.bin")   ✔ VERIFIED
0x0F4  "KCNE" (=ENCK) block: 0x20, 0x800, 0x800, 0x80000003, then 0x200 B of signature/key material
       (0x800 = 2048 bits — matches BLF Key_Size_in_bits=2048)
0x330..0x3FF  zero padding, 0x400..0x678  more high-entropy material (2nd signature / cert)
```
`DTim.Recovery` is the same layout for `TIM2` @0x590000 with count=1 and **no** image hash (recovery
slot unused in this package).

### 3.9 `DKB_timheader.bin` (4 316 B)

Same TIM structure as `1.bin` but with `IBKD` (=`DKB`, "debug/key block") as the first ID and only
2 entries; carries the reserved-data/DDR block too. `SWD.log` shows the flasher parses this first
("Parse DKB Tim image. Number of Images listed in TIM: 2") and then "Parse FBF Tim image … 2".

---

## 4. OS / runtime evidence (task item 5)

| runtime | verdict | evidence |
|---|---|---|
| ThreadX + Marvell OSA | **YES (ARM core)** | `osa_tx_init.c`, `osa_tx_run.c`, `OsaMsgQSend/OsaMsgQRecv`, `Tx Status 0x%x, OSA Status 0x%x`, `OS_SUCCESS == OsaMemCreatePool(...)`, `nestedGLocksCounter`, `System Timer Thread` (cpz5) |
| Linux / Android / busybox / u-boot | **NO** | zero hits for `Linux`, `busybox`, `u-boot`, `uImage`, `ext4`, `UBIFS`, `init.rc`, `adb` (the 8 "adb" hits are `readback`/`sdio_readb` false positives), no `/etc/`, no `fstab` |
| FreeRTOS / uC/OS / Nucleus / VxWorks | NO | only `MRDInitNucleus` (an MRD init function, not the Nucleus RTOS) |
| lwIP | YES | `tcp_process_refused_data`, `tcp_recv_null`, `lwip` in AT command `at*lwipctrl=firewall,...` |
| Web server | **Mongoose 3.0** + CGI | `Server: Mongoose/3.0`, `HTTP/1.1 %d OK`, `REQUEST_URI=`, `QUERY_STRING=`, `login.cgi`, `.lzma` static files |
| TR-069 / CWMP | YES | 345 `tr069` strings, `cwmp:GetParameterValuesResponse`, `urn:dslforum-org:...`, SOAP envelopes, `[tr069]Set parameter value`, `acs.xml`, `acs_imsi`, `acs_secret_mode` |
| STUN | YES (TR-069 UDP) | `[STUN]` ×49, `HTTP/1.1 200 OK\r\nContent-Length: 0` |
| MQTT / OMA-DM | no | 0 hits |
| AT command interpreter | YES, large | 355 `AT+` hits: `AT+CFUN`, `AT+CEREG`, `AT+CGREG?`, `AT+COPS`, `AT+CIMI`, `AT+CMEE`, `AT+CUSD`, `AT+CAOC`, `AT+MEDCR`, `AT*CGDFLT`, `AT*SELECTVSIM`, `+MIFIDIALMODE`, `+WIFIWAKE`, `+SYSWAKE`, `+DIALE`, plus an operator/APN table incl. `AT&T`, `TelenorS`, `3 AT`, `CHN-…` |
| WLAN | YES | `wpa_supplicant` (×14), `RSN: Derived PMKID using HMAC-SHA-1`, `WPS: KDK`, `WPA: Send EAPOL(...)`, `[aic]sdio_readb` driver |
| Modem stack | YES | EPDCP/RRC/RLC/MAC (`emacul.c`, `emacdl.c`, `emacra.c`, `lterlc.c`, `epdcprrcsap.c`), `lterlcam.c`, GPRS/PS build paths `w:\3g_ps\rls\tplgsm\...` |
| Crash/engineering log | YES | `Exception - FatalError`, `PrefetchAbort`, `EE LOG: Save stack context(SP 0x%x)`, `EE LOG: Task Name:%s`, `com_%s.bin`, `[AT %.8X]`, `diag Phase1 Init`, `diag_buff.c` |
| Vendor strings | `flymodem` / `Flymodem` (cpz4/5/6), `GuilinLite: flymodem` (2.bin), `PMIC_Guilin_Configure_Marvell_LMIFI_V5R0`, `get_flymodem_card_version`, `NezhaC/Falcon MIFI`, `20111210_WUKONG_MIFI3_056_version`, `ASROTA-F` / `Clear asr fota flag` / `asr-ril.h` (ASR-maintained code base) |
| URLs | `http://`, `https://` (HTTP client), `http://schemas.xmlsoap.org/soap/envelope/`, `http://www.w3.org/2001/XMLSchema`, `127.0.0.1`, `8.8.8.8` (firewall example) |
| Chinese strings | none (all GBK "hits" are false positives from binary data; the only CJK is in the filename/`使用说明.docx`) |

---

## 5. Secure boot / integrity (task item 6)

* **BLF (`10.bin`) `[Digital_Signature_Data]` / `[DTIM_Keys_Data]`:**
  `Hash_Algorithm_ID = SHA-256`, `DSA_Algorithm = PKCS1_v1_5_Ippcp` (Marvell/Intel IPP-Crypto),
  `Key_Size_in_bits = 2048`, `Trusted = 1`. The `RSA_Public_Exponent` / `RSA_System_Modulus` /
  `RSA_Private_Key` fields are **empty** — the flasher does not need (and is not given) the key;
  verification happens on-device.
* **Boot ROM**: `2.bin` prints/burns `OEM Key Hash`, `Fuse LifeCycle`, `Application Subsystem
  Configuration`, `Communication Subsystem Configuration`, `BootROM OP Mode`, `UUID`,
  `fuse SBE`, `[SEC]ProvisionPlatform`, `[SEC]SecurityInitialization`, `[SEC]Configure PP Setting`.
  So the OEM key hash lives in **eFuses**, and the first stage is authenticated by the BootROM.
* **DTIM / IMAP chain** (`2.bin`): `[SEC]ValiateDTIM pass`, `[SEC]Number of DTIM: `,
  `IMAP Error Format`, `IMAP DTIM Load Error`, `[SEC]LoadAllDTIM ERR, ret=`,
  `[SEC]Load DTIM1` / `[SEC]Load DTIM2`, `[SEC]Load all DTIMs except DTIM1 and DTIM2`,
  `IMAP Image Valiate Error:`, `Valiate Error Image ID:`, `[SEC]IMAP Package Not Found`,
  `[SEC]IMAP image validate error`. `DTim.Primary`/`DTim.Recovery` hold the per-image SHA-256 +
  the `ENCK` 2048-bit signature block.
* **Verified pins (this package):**
  * `2.bin` SHA-256 `d1d7b1b5…3610e3dc` is in `1.bin` (entry 1) → **OBM is hash-pinned**.
  * `4.bin` SHA-256 `998360b6…601b17d3bc` is in `DTim.Primary` (entry 1) → **OSLO is hash-pinned**,
    and the DTIM itself is RSA-signed.
  * `3.bin`, `5.bin`, `6.bin`, `7.bin`, `8.bin`, `9.bin` have **`hash_len = 0`** in the TIM →
    **no per-image hash**.
* Weak/interesting spots (report, not recommendation):
  * `IASR[download]  RSA image, always mark to pass` (4.bin @RAM 0x063E1100 +) — a code path that
    *skips* RSA validation; `RAW checksum is zero, always …`.
  * `[SEC]ValiateDTIM` / `[SEC]LTG uboot` / `[SEC]LWG uboot` prefixed messages show the checks are
    switchable per image class.
  * `Force to Non-Production Mode` / `NO Production Mode` / `fuse SBE` strings in `2.bin`
    (0x1373D, 0x1375B) — a factory bypass path exists.
  * `[OTA]updater CRC: 0x%x(check), 0x%x(calc)` — the OTA updater itself is CRC-checked (not signed).

---

## 6. What this means for modifying the firmware

**Hard (signature/hash pinned):**
1. **`4.bin` (OSLO)** — the interesting one (all app logic, web handlers, AT commands).
   Its SHA-256 is inside `DTim.Primary`, which is RSA-2048/PKCS#1 v1.5 signed and checked by the
   BootROM-anchored OBM (`[SEC]ValiateDTIM`). Patching means: decompress the affected `RW_CPZ_*`
   stream, patch, re-LZMA, fix that stream's size in the `RW_CPZ_*` table **and** the running offsets
   of all later streams, then recompute the SHA-256 and **re-sign the DTIM** — which needs the OEM
   private key that is *not* in the package. Practical routes: exploit the `IASR…always mark to pass`
   path / non-production mode / a patched `2.bin`, or keep patches size-neutral and hope for a
   verification bypass on the target unit.
2. **`2.bin` (OBM)** — SHA-256 pinned in `1.bin`; `1.bin` is the BootROM's entry descriptor
   (boot-flash signature `0x5350491B` + OEM key hash in fuses). Modifying the loader also requires
   re-signing the TIM.
3. `1.bin` itself / `DTim.*` — signed/anchored; but the **DDR init script and flash layout in
   `1.bin` are plain data** — if the device accepts an unsigned TIM (non-production fuse state),
   DDR timings/frequency and the partition map are freely editable there (and in `10.bin`, which is
   only the PC-side flasher config: `Flash_Address_Lo`, `Erase_All_Flash`, `Skip_Blocks_Number`,
   `Trusted`).

**Easy (no hash in any TIM):**
4. **`6.bin` (WEBI)** — the web UI: HTML/JS/CSS/XML/APN lists and `xml_action.cgi`. Change the UI,
   default settings, APN database, login page. Keep the FE CA FE CA framing + per-member
   (L)ZMA/size fields intact; `www\index.html.lzma` shows the tool accepts `.lzma`-suffixed members.
5. **`7.bin` (WIFI)** — `fmacfw_calib_8800dc_h_u02.bin`: WiFi calibration/mac. Board-specific;
   replacing it changes RF behaviour, and it is *not* signed, so unlock/regdomain edits are possible.
6. **`8.bin` (RFBN)** — plain LZMA1; edit the RF-API/FEM config strings and tables and re-LZMA to
   ≤ 0xC3C–13 bytes (or grow, since the partition is 0x10000).
7. **`9.bin` (MADC)** — raw calibration blob with a version header; band/gain tables can be edited
   in place. Same size, no checksum observed.
8. **`5.bin` (GRBI)** — DSP code; not signed, but it is a raw LZMA container of a proprietary DSP ISA
   with no public toolchain — realistically only the *embedded strings/tables* (or a whole-image
   swap from another build) are practical.

**Caveats / gotchas found:**
* **`3.bin` is not `RBLI` code.** The BLF and `1.bin` call slot 3 `RBLI` @0x20000 → load 0x07C4F000,
  but the shipped `3.bin` is an FE CA FE CA container with `IMEI.bin` (IMEI
  `<厂商模板IMEI>`, OEM `Marvell000SA0067`), `MEP.bin` and `WlanCalData_ext.conf`, and the remaining
  64 KiB is zero-filled. Either this "通刷" repack deliberately reuses slot 3 as the identity/NV
  partition (i.e. **flashing it overwrites IMEI + WLAN cal** — back it up first), or the package is
  inconsistent. Flag this before flashing.
* `4.bin`'s last LZMA stream (`RW_CPZ_AREMAIN` @0x262000, 0xF000 B) is **truncated** — no
  end-of-stream marker; only ~314 KB of the expected segment can be recovered (`osa_mem.c` /
  FMEM allocator strings appear at its start, so it is real code, cut at the file boundary).
  A 2 560 000-byte file that ends mid-stream is a red flag for a bad dump/repack.
* The LZMA "alone" size fields in `4.bin`/`5.bin` are wrong/ignored; always decompress with a raw
  LZMA1 decoder (`lc=3,lp=0,pb=2`, dict 1 MiB) and let the end marker terminate.
* The 4-char tags are byte-reversed everywhere; when patching tables, keep the reversal
  (`TIMH`→`HMIT`) and the `0xBAD0DEAD` (`ad de d0 ba`) sentinels.
* On-device the whole OS is one ThreadX image at 0x06000000 with the PS stack, the app, the web
  server (Mongoose 3.0) and the WPA supplicant in the same address space — there is **no shell, no
  Linux, no telnetd/ssh**, so "enable a debug interface" means adding one to the Mongoose CGI
  handler set (`xml_action.cgi` handlers in `4.bin`) or an AT command in cpz5's command table.
* Product-variant selector tables exist at `4.bin` 0x1200 (`MMIFI/MIFI3/MIFI4/MIFI5/MINSYS/ZMIFI/
  TPLIN/TIGX/GNSS`, `SHM/HSIC/HSI/SPI/NONE`) — the cleanest place to re-target a firmware for a
  different board variant, if the hash/signature problem is solved first.

---

## 7. Reproduce

```
mkdir -p /tmp/fw-img && cp <fwdir>/*.bin <fwdir>/DTim.* /tmp/fw-img/
# 8.bin
python3 -c "import lzma;open('8.dec','wb').write(lzma.decompress(open('8.bin','rb').read(),format=lzma.FORMAT_ALONE))"
# 4.bin (9 streams)
python3 - <<'P'
import lzma
d=open('4.bin','rb').read()
offs=[0x2000,0x59000,0x70000,0x94000,0xac000,0x115000,0x18a000,0x1db000,0x262000]
for i,o in enumerate(offs):
    try: out=lzma.decompress(d[o:],format=lzma.FORMAT_ALONE)
    except Exception: out=b''
    open('/tmp/fw-img/cpz%d.bin'%i,'wb').write(out)
P
# 5.bin (4 raw streams)
python3 - <<'P'
import lzma
d=open('5.bin','rb').read()
f=[{"id":lzma.FILTER_LZMA1,"dict_size":0x100000,"lc":3,"lp":0,"pb":2}]
for i,(o,sz) in enumerate([(0x1000,0x4d000),(0x4e000,0x46000),(0x94000,0x1a000),(0xae000,0x13000)]):
    dec=lzma.LZMADecompressor(format=lzma.FORMAT_RAW,filters=f)
    open('/tmp/fw-img/g%d.bin'%i,'wb').write(dec.decompress(d[o+13:o+sz],max_length=4_000_000))
P
```
Verification that `4.bin`'s SHA-256 in `DTim.Primary` matches, and that `2.bin`'s SHA-256 in `1.bin`
matches, is in §3.1/§3.8 (both true).
