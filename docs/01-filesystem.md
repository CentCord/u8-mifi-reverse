# Flymodem U8 (Marvell PXA1826) custom filesystem — format specification & extraction report

Scope: `3.bin` (65536 B), `6.bin` (519092 B), `7.bin` (65536 B) from
`FU8_6.6.6_新方案通刷版本/`. The firmware directory was only read; all output is under
`/tmp/fw-fs/`.

**Bottom line:** the three images are a simple "tagged record" filesystem: a 20-byte
superblock, then back-to-back records of `0x88`-byte header + payload, terminated by
`0xDADADADA` and (usually) 0xFF-filled to the partition size. The 4-byte value at offset
0x04 is **Adler-32 over `image[0x08 : offset_of_DADADADA]`**. Payload lengths are
4-byte aligned and padded with 0xFF; 66 files in 6.bin and all 3 files in 7.bin are
**LZMA-alone** streams. A parser and a byte-exact repacker were written and verified:
repacking all three images from the parsed records reproduces the originals
**byte-for-byte**.

---

## 1. Format specification (byte level)

### 1.1 Overall layout

```
offset 0x00  +---------------------------+
             | superblock (0x14 bytes)   |
offset 0x14  +---------------------------+
             | record 0                  |  <- 0x88-byte header + data_len payload
             +---------------------------+
             | record 1                  |
             +---------------------------+
             | ...                       |
             +---------------------------+
  E          | 0xDA 0xDA 0xDA 0xDA       |  <- end-of-records marker (4 bytes)
  E+4        | 0xFF fill to end of part. |  <- optional; 3.bin/7.bin have it, 6.bin not
             +---------------------------+
```
`E` (end of records) is where the checksum range ends. Next record offset is always
`prev_offset + 0x88 + prev_data_len` — records are packed with no gaps and **no page
alignment** (all offsets are nevertheless multiples of 4 because `0x14`, `0x88` and all
lengths are multiples of 4).

### 1.2 Superblock — 0x14 bytes

| Off | Size | Type | Value / meaning |
|----:|-----:|------|-----------------|
| 0x00 | 4 | u32 LE | magic `0xCAFEFECA` (bytes `FE CA FE CA`) |
| 0x04 | 4 | u32 LE | **Adler-32 checksum** over `image[0x08 : E]` (see 1.6) |
| 0x08 | 4 | u32 LE | format version, `0x00001019` in all three images |
| 0x0C | 4 | u32 LE | 0 |
| 0x10 | 4 | u32 LE | 0 |

The two zero words are constant in the leaked images; the checksum covers them (they sit
inside the checksummed range), so they must be preserved on repack.

### 1.3 Record — 0x88-byte header followed by payload

| Off (rel.) | Size | Type | Meaning |
|-----------:|-----:|------|---------|
| +0x00 | 2 | u16 LE | **tag / type** (observed: 0x1000 for all 192 web files in 6.bin; 0x87AB for all 3 WiFi-firmware blobs in 7.bin; 0x0010 / 0x0015 / 0x0020 for IMEI.bin / MEP.bin / WlanCalData_ext.conf in 3.bin) |
| +0x02 | 2 | u16 LE | record magic `0xCAFE` (bytes `FE CA`) |
| +0x04 | 3 | u24 LE | **stored payload length** — length of the payload actually present, including 0xFF alignment padding; always a multiple of 4 in these images |
| +0x07 | 1 | u8 | **flags** — observed values only 0,1,2,3; distribution in 6.bin is 48/41/55/48, i.e. looks like a 2-bit field (file version/generation?). Meaning not yet proven; see §6.1 |
| +0x08 | 128 | char[128] | **name**: backslash-separated path, NUL-terminated, NUL-padded to 128 bytes. No directories are stored; the tree is implied by `\` in the path. Longest name seen: 65 chars (`www\static\js\SvgIcon.vue_vue_type_script_setup_true_lang.js.lzma`) |
| +0x88 | *len* | bytes | **payload** |

Notes:
* The 24-bit length is essential — e.g. `www\static\js\.pnpm.js.lzma` has
  length `0x034210` = 213,520 B (bytes `10 42 03`); parsing it as a u16 makes the
  record chain break at 0x15738, while the u24 value lands exactly on the next record
  header at 0x45738.
* The `flags` byte is **not** part of the length and **not** a compression flag: LZMA
  streams occur with flags 0,1,2,3 alike (e.g. `fmacfw_patch_8800dc_h_u02.bin` is LZMA
  with flags 0, `index.html.lzma` is LZMA with flags 1).

### 1.4 Payload encoding / padding

* **Length is always a multiple of 4** (192/192 records in 6.bin). Text payloads
  regularly end with 1–3 bytes of `0xFF` before the next record, e.g.
  `www\data\mtu.txt` (216 B) ends with `...{22210, 1400}\xff\xff\xff`,
  `www\last_login.txt` (88 B) ends with `</RGW>\r\n\xff\xff`.
  Trailing-FF run lengths over 6.bin: 0→48, 1→41, 2→54, 3→48 (uniform, as expected for
  4-byte alignment). This indicates the writer pads each payload with `0xFF` to a
  4-byte boundary and stores the padded length. **The unpadded file size is not stored**.
* **LZMA-alone streams**: 66 of the 192 files in 6.bin and all 3 files in 7.bin start
  with the 13-byte LZMA-alone header `5D <dict u32 LE> <uncompressed size u64 LE>`:
  * web assets: `5d 00 00 80 00` → dict = 8 MiB (0x800000);
  * WiFi blobs (7.bin): `5d 00 00 10 00` → dict = 1 MiB (0x100000).
  Web assets carry the `.lzma` suffix in their stored name
  (`www\index.html.lzma`, `www\static\js\*.js.lzma`, ...), the WiFi blobs do not.
  Python `lzma.decompress(data, format=lzma.FORMAT_ALONE)` decompresses all of them
  (the trailing 0xFF pad is ignored because the alone-header carries the exact
  uncompressed size).
* Non-compressed payloads include XML, HTML, CSS/JS (when not `.lzma`), PNG, ICO, plain
  text and small binaries.

### 1.5 Terminator and fill

* After the last payload: `DA DA DA DA` (`0xDADADADA`).
* `3.bin`: 62,520 bytes of `0xFF` up to the 64 KiB partition end;
  `7.bin`: 24,896 bytes of `0xFF`; `6.bin`: **no fill**, the file ends exactly after the
  terminator (519,092 B = 0x7EBB4).
* All fill bytes are `0xFF`; no other pattern observed.

### 1.6 Checksum

The u32 at 0x04 is:

```python
import zlib
end_of_records = <offset of the 0xDADADADA terminator>
checksum = zlib.adler32(image[0x08:end_of_records]) & 0xFFFFFFFF
```

i.e. Adler-32 (initial value 1, as in zlib) over the version word, the reserved words
and **all record headers and payloads**, but **not** the magic, not the checksum field,
not the `0xDADADADA` terminator and not the trailing 0xFF fill. Verified on all three
images:

| image | stored checksum | Adler-32 over `[0x08:E]` |
|-------|----------------:|--------------------------|
| 3.bin | `0x663E2BCB` | `0x663E2BCB` |
| 6.bin | `0x2AFFDE60` | `0x2AFFDE60` |
| 7.bin | `0x63EFAB2D` | `0x63EFAB2D` |

(CRC-32, CRC-32/MPEG-2, CRC-32/BZIP2, POSIX, MD5/SHA1 prefixes and partial ranges were
tested and do not match — it is Adler-32 over exactly that range.)

### 1.7 Directory model

There are no directory records, inode numbers, timestamps or permissions. A file is
identified only by its full backslash path; the `www\` prefix in 6.bin and the flat names
in 3.bin/7.bin are just strings. Entry order in the image is the creation/record order
(6.bin: `www\access.htdigest`, then `www\data\*`, `www\defaults\*`, `www\static\*`,
`www\WEB-INF\*`, `www\xml\*`, `www\xmldata\*`, `www\xml_action.cgi`).

### 1.8 Example: first record of 3.bin

```
00000000: feca feca cb2b 3e66 1910 0000 0000 0000   magic, Adler32, version, reserved
00000010: 0000 0000 1000 feca 0401 0003 494d 4549   tag=0x0010 magic=0xCAFE len=0x000104 flags=3 "IMEI..."
00000020: 2e62 696e 0000 ... 0000                     "IMEI.bin" + NUL pad to 128 bytes
0000009c: 3335 3230 3939 ...                         payload (260 bytes, "<厂商模板IMEI>Marvell000SA0067UUU...")
```
First record: tag `0x0010`, len `0x0104`=260, flags 3, name `IMEI.bin`, payload at 0x9C,
next record at `0x9C+0x104 = 0x1A0`.

---

## 2. Validation evidence

Parsing all three images with the rules above yields a clean chain and exact accounting:

| image | records | sum of payloads | header overhead (0x14 + n*0x88) | records end | terminator | file size |
|-------|--------:|----------------:|-----------------------------------:|------------:|-----------|----------:|
| 3.bin | 3 | 2,584 | 0x14+3*0x88 = 0x1AC | 0xBC4 | `DADADADA` at 0xBC4 | 0x10000 (64 KiB) |
| 6.bin | 192 | 492,956 | 0x14+192*0x88 = 0x6614 | 0x7EBB0 | `DADADADA` at 0x7EBB0 | 0x7EBB4 (519,092) |
| 7.bin | 3 | 40,208 | 0x1AC | 0x9EBC | `DADADADA` at 0x9EBC | 0x10000 (64 KiB) |

* `0x14 + Σ(0x88 + len)` equals the terminator offset exactly in all three images (then 4 more bytes for `DADADADA`).
* Every `FE CA` at a record boundary is followed by a sane length and an ASCII name; the
  parser rejects nothing and leaves **zero unexplained bytes** (everything after the
  terminator is `0xFF` fill, or nothing in the case of 6.bin).
* Each extracted file is exactly `len` bytes; LZMA payloads decompress with the size
  declared in their own header.
* **Round-trip proof:** `repack_fs.py` rebuilds the superblock, all records, the
  terminator, the 0xFF fill and the Adler-32 checksum from the parsed records and
  produces images **identical to the originals** for 3.bin, 6.bin and 7.bin.

---

## 3. 3.bin / 7.bin listings

| # | record off | data off | stored size | LZMA out | tag | flags | name |
|---:|---:|---:|---:|---:|---:|---:|---|
| 0 | 0x000014 | 0x00009c | 260 |  | 0x0010 | 3 | `IMEI.bin` |
| 1 | 0x0001a0 | 0x000228 | 2040 |  | 0x0015 | 3 | `MEP.bin` |
| 2 | 0x000a20 | 0x000aa8 | 284 |  | 0x0020 | 0 | `WlanCalData_ext.conf` |
| 0 | 0x000014 | 0x00009c | 17792 | 33428 | 0x87ab | 1 | `fmacfw_calib_8800dc_h_u02.bin` |
| 1 | 0x00461c | 0x0046a4 | 21992 | 31652 | 0x87ab | 0 | `fmacfw_patch_8800dc_h_u02.bin` |
| 2 | 0x009c8c | 0x009d14 | 424 | 792 | 0x87ab | 3 | `fmacfw_patch_tbl_8800dc_h_u02.bin` |


Decompressed WiFi firmware blobs (7.bin): `fmacfw_calib_8800dc_h_u02.bin` 33,428 B,
`fmacfw_patch_8800dc_h_u02.bin` 31,652 B, `fmacfw_patch_tbl_8800dc_h_u02.bin` 792 B
(ARM code + a build string `ti Sep 09 2025 20:57:30 - g3b2e38em`; the `8800dc` naming
points at a Marvell 88W8801-class WiFi MAC/PHY firmware + patch + patch table).

## 4. 6.bin full listing (web root: 192 files, 519,092 B image, 492,956 B stored payload)

"LZMA out" = decompressed size. Stored sizes include the 0xFF alignment pad.

| # | record off | data off | stored size | LZMA out | tag | flags | name |
|---:|---:|---:|---:|---:|---:|---:|---|
| 0 | 0x000014 | 0x00009c | 104 |  | 0x1000 | 0 | `www\access.htdigest` |
| 1 | 0x000104 | 0x00018c | 7968 |  | 0x1000 | 3 | `www\data\2_apn.txt` |
| 2 | 0x0020ac | 0x002134 | 3308 |  | 0x1000 | 3 | `www\data\3_apn.txt` |
| 3 | 0x002e20 | 0x002ea8 | 12080 |  | 0x1000 | 2 | `www\data\4_apn.txt` |
| 4 | 0x005dd8 | 0x005e60 | 1832 |  | 0x1000 | 2 | `www\data\5_apn.txt` |
| 5 | 0x006588 | 0x006610 | 1020 |  | 0x1000 | 3 | `www\data\6_apn.txt` |
| 6 | 0x006a0c | 0x006a94 | 4172 |  | 0x1000 | 1 | `www\data\7_apn.txt` |
| 7 | 0x007ae0 | 0x007b68 | 216 |  | 0x1000 | 3 | `www\data\mtu.txt` |
| 8 | 0x007c40 | 0x007cc8 | 56 |  | 0x1000 | 3 | `www\data\psm_white.txt` |
| 9 | 0x007d00 | 0x007d88 | 48 |  | 0x1000 | 0 | `www\data\pswd.htdigest` |
| 10 | 0x007db8 | 0x007e40 | 600 |  | 0x1000 | 1 | `www\data\Settings_preferences.xml` |
| 11 | 0x008098 | 0x008120 | 436 |  | 0x1000 | 1 | `www\defaults\acs.xml` |
| 12 | 0x0082d4 | 0x00835c | 1268 |  | 0x1000 | 3 | `www\defaults\admin.xml` |
| 13 | 0x008850 | 0x0088d8 | 340 |  | 0x1000 | 0 | `www\defaults\custom_fw.xml` |
| 14 | 0x008a2c | 0x008ab4 | 336 |  | 0x1000 | 1 | `www\defaults\detailed_log.xml` |
| 15 | 0x008c04 | 0x008c8c | 60 |  | 0x1000 | 2 | `www\defaults\device_date.xml` |
| 16 | 0x008cc8 | 0x008d50 | 660 |  | 0x1000 | 3 | `www\defaults\device_management.xml` |
| 17 | 0x008fe4 | 0x00906c | 196 |  | 0x1000 | 2 | `www\defaults\dynamic_dns.xml` |
| 18 | 0x009130 | 0x0091b8 | 156 |  | 0x1000 | 2 | `www\defaults\file_share.xml` |
| 19 | 0x009254 | 0x0092dc | 352 |  | 0x1000 | 1 | `www\defaults\firewall.xml` |
| 20 | 0x00943c | 0x0094c4 | 296 |  | 0x1000 | 3 | `www\defaults\internet_access_control.xml` |
| 21 | 0x0095ec | 0x009674 | 824 |  | 0x1000 | 1 | `www\defaults\lan.xml` |
| 22 | 0x0099ac | 0x009a34 | 116 |  | 0x1000 | 0 | `www\defaults\locale.xml` |
| 23 | 0x009aa8 | 0x009b30 | 2580 |  | 0x1000 | 3 | `www\defaults\message.xml` |
| 24 | 0x00a544 | 0x00a5cc | 688 |  | 0x1000 | 3 | `www\defaults\message_test.xml` |
| 25 | 0x00a87c | 0x00a904 | 1012 |  | 0x1000 | 2 | `www\defaults\phonebook.xml` |
| 26 | 0x00acf8 | 0x00ad80 | 504 |  | 0x1000 | 3 | `www\defaults\pin_puk.xml` |
| 27 | 0x00af78 | 0x00b000 | 280 |  | 0x1000 | 0 | `www\defaults\port_filter.xml` |
| 28 | 0x00b118 | 0x00b1a0 | 268 |  | 0x1000 | 2 | `www\defaults\port_forwarding.xml` |
| 29 | 0x00b2ac | 0x00b334 | 432 |  | 0x1000 | 0 | `www\defaults\port_forward_trigger.xml` |
| 30 | 0x00b4e4 | 0x00b56c | 1004 |  | 0x1000 | 0 | `www\defaults\statistics.xml` |
| 31 | 0x00b958 | 0x00b9e0 | 112 |  | 0x1000 | 1 | `www\defaults\theme.xml` |
| 32 | 0x00ba50 | 0x00bad8 | 616 |  | 0x1000 | 1 | `www\defaults\time_setting.xml` |
| 33 | 0x00bd40 | 0x00bdc8 | 464 |  | 0x1000 | 0 | `www\defaults\upgrade_firmware.xml` |
| 34 | 0x00bf98 | 0x00c020 | 3820 |  | 0x1000 | 2 | `www\defaults\wan.xml` |
| 35 | 0x00cf0c | 0x00cf94 | 584 |  | 0x1000 | 1 | `www\defaults\webdav_management.xml` |
| 36 | 0x00d1dc | 0x00d264 | 60 |  | 0x1000 | 1 | `www\defaults\wlan_guest1_security.xml` |
| 37 | 0x00d2a0 | 0x00d328 | 312 |  | 0x1000 | 2 | `www\defaults\wlan_mac_filters.xml` |
| 38 | 0x00d460 | 0x00d4e8 | 1152 |  | 0x1000 | 2 | `www\defaults\wlan_primary_security.xml` |
| 39 | 0x00d968 | 0x00d9f0 | 704 |  | 0x1000 | 2 | `www\defaults\wlan_settings.xml` |
| 40 | 0x00dcb0 | 0x00dd38 | 176 |  | 0x1000 | 2 | `www\defaults\wlan_wps_client.xml` |
| 41 | 0x00dde8 | 0x00de70 | 1076 | 2569 | 0x1000 | 1 | `www\index.html.lzma` |
| 42 | 0x00e2a4 | 0x00e32c | 88 |  | 0x1000 | 2 | `www\last_login.txt` |
| 43 | 0x00e384 | 0x00e40c | 36 |  | 0x1000 | 3 | `www\login.cgi` |
| 44 | 0x00e430 | 0x00e4b8 | 68 |  | 0x1000 | 0 | `www\META-INF\context.xml` |
| 45 | 0x00e4fc | 0x00e584 | 220 | 657 | 0x1000 | 0 | `www\static\css\flymodem.css.lzma` |
| 46 | 0x00e660 | 0x00e6e8 | 288 | 438 | 0x1000 | 2 | `www\static\css\index.css.lzma` |
| 47 | 0x00e808 | 0x00e890 | 136 | 161 | 0x1000 | 2 | `www\static\css\index10.css.lzma` |
| 48 | 0x00e918 | 0x00e9a0 | 3520 | 17749 | 0x1000 | 2 | `www\static\css\index11.css.lzma` |
| 49 | 0x00f760 | 0x00f7e8 | 224 | 657 | 0x1000 | 3 | `www\static\css\index2.css.lzma` |
| 50 | 0x00f8c8 | 0x00f950 | 208 | 302 | 0x1000 | 3 | `www\static\css\index3.css.lzma` |
| 51 | 0x00fa20 | 0x00faa8 | 184 | 315 | 0x1000 | 0 | `www\static\css\index4.css.lzma` |
| 52 | 0x00fb60 | 0x00fbe8 | 136 | 161 | 0x1000 | 2 | `www\static\css\index5.css.lzma` |
| 53 | 0x00fc70 | 0x00fcf8 | 136 | 161 | 0x1000 | 2 | `www\static\css\index6.css.lzma` |
| 54 | 0x00fd80 | 0x00fe08 | 284 | 619 | 0x1000 | 2 | `www\static\css\index7.css.lzma` |
| 55 | 0x00ff24 | 0x00ffac | 208 | 455 | 0x1000 | 0 | `www\static\css\index8.css.lzma` |
| 56 | 0x01007c | 0x010104 | 340 | 682 | 0x1000 | 2 | `www\static\css\index9.css.lzma` |
| 57 | 0x010258 | 0x0102e0 | 120 | 187 | 0x1000 | 1 | `www\static\css\lan.css.lzma` |
| 58 | 0x010358 | 0x0103e0 | 4288 |  | 0x1000 | 2 | `www\static\ico\favicon.ico` |
| 59 | 0x0114a0 | 0x011528 | 213520 | 854420 | 0x1000 | 3 | `www\static\js\.pnpm.js.lzma` |
| 60 | 0x045738 | 0x0457c0 | 908 | 1928 | 0x1000 | 2 | `www\static\js\add.js.lzma` |
| 61 | 0x045b4c | 0x045bd4 | 1492 | 3332 | 0x1000 | 0 | `www\static\js\apn.js.lzma` |
| 62 | 0x0461a8 | 0x046230 | 2032 | 5332 | 0x1000 | 0 | `www\static\js\blacklist.js.lzma` |
| 63 | 0x046a20 | 0x046aa8 | 1116 | 2059 | 0x1000 | 3 | `www\static\js\changeNetworkMode.js.lzma` |
| 64 | 0x046f04 | 0x046f8c | 1232 | 3076 | 0x1000 | 0 | `www\static\js\delete.js.lzma` |
| 65 | 0x04745c | 0x0474e4 | 1600 | 4756 | 0x1000 | 0 | `www\static\js\device.js.lzma` |
| 66 | 0x047b24 | 0x047bac | 664 | 1359 | 0x1000 | 0 | `www\static\js\deviceInfo.js.lzma` |
| 67 | 0x047e44 | 0x047ecc | 904 | 1976 | 0x1000 | 1 | `www\static\js\eye-open.js.lzma` |
| 68 | 0x048254 | 0x0482dc | 3468 | 4459 | 0x1000 | 1 | `www\static\js\fail.js.lzma` |
| 69 | 0x049068 | 0x0490f0 | 592 | 1108 | 0x1000 | 3 | `www\static\js\flymodem.js.lzma` |
| 70 | 0x049340 | 0x0493c8 | 1664 | 3890 | 0x1000 | 3 | `www\static\js\guid.js.lzma` |
| 71 | 0x049a48 | 0x049ad0 | 36688 | 117550 | 0x1000 | 0 | `www\static\js\index.js.lzma` |
| 72 | 0x052a20 | 0x052aa8 | 1720 | 3776 | 0x1000 | 2 | `www\static\js\index.vue_vue_type_script_setup_true_lang.js.lzma` |
| 73 | 0x053160 | 0x0531e8 | 1224 | 2444 | 0x1000 | 3 | `www\static\js\index.vue_vue_type_script_setup_true_lang2.js.lzma` |
| 74 | 0x0536b0 | 0x053738 | 7824 | 18596 | 0x1000 | 0 | `www\static\js\index10.js.lzma` |
| 75 | 0x0555c8 | 0x055650 | 1400 | 3028 | 0x1000 | 3 | `www\static\js\index11.js.lzma` |
| 76 | 0x055bc8 | 0x055c50 | 1532 | 3673 | 0x1000 | 1 | `www\static\js\index12.js.lzma` |
| 77 | 0x05624c | 0x0562d4 | 1092 | 2034 | 0x1000 | 1 | `www\static\js\index13.js.lzma` |
| 78 | 0x056718 | 0x0567a0 | 4344 | 9909 | 0x1000 | 2 | `www\static\js\index14.js.lzma` |
| 79 | 0x057898 | 0x057920 | 1940 | 5065 | 0x1000 | 3 | `www\static\js\index15.js.lzma` |
| 80 | 0x0580b4 | 0x05813c | 5208 | 8618 | 0x1000 | 3 | `www\static\js\index16.js.lzma` |
| 81 | 0x059594 | 0x05961c | 272 | 346 | 0x1000 | 1 | `www\static\js\index17.js.lzma` |
| 82 | 0x05972c | 0x0597b4 | 1172 | 2450 | 0x1000 | 0 | `www\static\js\index18.js.lzma` |
| 83 | 0x059c48 | 0x059cd0 | 1536 | 3667 | 0x1000 | 2 | `www\static\js\index19.js.lzma` |
| 84 | 0x05a2d0 | 0x05a358 | 236 | 287 | 0x1000 | 0 | `www\static\js\index2.js.lzma` |
| 85 | 0x05a444 | 0x05a4cc | 224 | 377 | 0x1000 | 2 | `www\static\js\index20.js.lzma` |
| 86 | 0x05a5ac | 0x05a634 | 296 | 744 | 0x1000 | 3 | `www\static\js\index21.js.lzma` |
| 87 | 0x05a75c | 0x05a7e4 | 228 | 412 | 0x1000 | 3 | `www\static\js\index22.js.lzma` |
| 88 | 0x05a8c8 | 0x05a950 | 288 | 492 | 0x1000 | 1 | `www\static\js\index23.js.lzma` |
| 89 | 0x05aa70 | 0x05aaf8 | 128 | 125 | 0x1000 | 0 | `www\static\js\index24.js.lzma` |
| 90 | 0x05ab78 | 0x05ac00 | 140 | 136 | 0x1000 | 3 | `www\static\js\index25.js.lzma` |
| 91 | 0x05ac8c | 0x05ad14 | 1604 | 3992 | 0x1000 | 1 | `www\static\js\index26.js.lzma` |
| 92 | 0x05b358 | 0x05b3e0 | 6372 | 12455 | 0x1000 | 0 | `www\static\js\index3.js.lzma` |
| 93 | 0x05ccc4 | 0x05cd4c | 24184 | 51722 | 0x1000 | 1 | `www\static\js\index4.js.lzma` |
| 94 | 0x062bc4 | 0x062c4c | 5140 | 17213 | 0x1000 | 0 | `www\static\js\index5.js.lzma` |
| 95 | 0x064060 | 0x0640e8 | 3768 | 13115 | 0x1000 | 1 | `www\static\js\index6.js.lzma` |
| 96 | 0x064fa0 | 0x065028 | 1788 | 4612 | 0x1000 | 2 | `www\static\js\index7.js.lzma` |
| 97 | 0x065724 | 0x0657ac | 1696 | 4537 | 0x1000 | 0 | `www\static\js\index8.js.lzma` |
| 98 | 0x065e4c | 0x065ed4 | 9920 | 30239 | 0x1000 | 3 | `www\static\js\index9.js.lzma` |
| 99 | 0x068594 | 0x06861c | 1760 | 4201 | 0x1000 | 0 | `www\static\js\lan.js.lzma` |
| 100 | 0x068cfc | 0x068d84 | 424 | 635 | 0x1000 | 0 | `www\static\js\language.js.lzma` |
| 101 | 0x068f2c | 0x068fb4 | 1012 | 2035 | 0x1000 | 0 | `www\static\js\loginPwd.js.lzma` |
| 102 | 0x0693a8 | 0x069430 | 408 | 567 | 0x1000 | 2 | `www\static\js\logout.js.lzma` |
| 103 | 0x0695c8 | 0x069650 | 72 | 54 | 0x1000 | 2 | `www\static\js\mobile-logo.js.lzma` |
| 104 | 0x069698 | 0x069720 | 1896 | 3052 | 0x1000 | 3 | `www\static\js\mobile-restore.js.lzma` |
| 105 | 0x069e88 | 0x069f10 | 1188 | 2444 | 0x1000 | 3 | `www\static\js\mobile.js.lzma` |
| 106 | 0x06a3b4 | 0x06a43c | 1664 | 5264 | 0x1000 | 3 | `www\static\js\pin.js.lzma` |
| 107 | 0x06aabc | 0x06ab44 | 564 | 909 | 0x1000 | 0 | `www\static\js\restart.js.lzma` |
| 108 | 0x06ad78 | 0x06ae00 | 664 | 1153 | 0x1000 | 3 | `www\static\js\restore.js.lzma` |
| 109 | 0x06b098 | 0x06b120 | 988 | 1883 | 0x1000 | 2 | `www\static\js\sleepSetting.js.lzma` |
| 110 | 0x06b4fc | 0x06b584 | 304 | 378 | 0x1000 | 1 | `www\static\js\SvgIcon.vue_vue_type_script_setup_true_lang.js.lzma` |
| 111 | 0x06b6b4 | 0x06b73c | 9244 |  | 0x1000 | 0 | `www\static\png\login-bg.png` |
| 112 | 0x06db58 | 0x06dbe0 | 4572 |  | 0x1000 | 2 | `www\static\png\login-logo.png` |
| 113 | 0x06edbc | 0x06ee44 | 8788 |  | 0x1000 | 2 | `www\static\png\mobile-logo.png` |
| 114 | 0x071098 | 0x071120 | 168 |  | 0x1000 | 1 | `www\version_num.txt` |
| 115 | 0x0711c8 | 0x071250 | 88 |  | 0x1000 | 2 | `www\WEB-INF\jboss-web.xml` |
| 116 | 0x0712a8 | 0x071330 | 504 |  | 0x1000 | 3 | `www\WEB-INF\web.xml` |
| 117 | 0x071528 | 0x0715b0 | 3452 |  | 0x1000 | 0 | `www\xml\ui_dongle.xml` |
| 118 | 0x07232c | 0x0723b4 | 3520 |  | 0x1000 | 1 | `www\xml\ui_mifi.xml` |
| 119 | 0x073174 | 0x0731fc | 240 |  | 0x1000 | 2 | `www\xmldata\acs.xml` |
| 120 | 0x0732ec | 0x073374 | 584 |  | 0x1000 | 0 | `www\xmldata\admin.xml` |
| 121 | 0x0735bc | 0x073644 | 132 |  | 0x1000 | 0 | `www\xmldata\aggregate_stats.xml` |
| 122 | 0x0736c8 | 0x073750 | 3508 |  | 0x1000 | 0 | `www\xmldata\config_save.xml` |
| 123 | 0x074504 | 0x07458c | 156 |  | 0x1000 | 2 | `www\xmldata\control_telnet.xml` |
| 124 | 0x074628 | 0x0746b0 | 188 |  | 0x1000 | 3 | `www\xmldata\custom_fw.xml` |
| 125 | 0x07476c | 0x0747f4 | 152 |  | 0x1000 | 0 | `www\xmldata\ddns_provider.xml` |
| 126 | 0x07488c | 0x074914 | 212 |  | 0x1000 | 2 | `www\xmldata\detailedlog.xml` |
| 127 | 0x0749e8 | 0x074a70 | 392 |  | 0x1000 | 2 | `www\xmldata\detailed_log.xml` |
| 128 | 0x074bf8 | 0x074c80 | 108 |  | 0x1000 | 2 | `www\xmldata\device_date.xml` |
| 129 | 0x074cec | 0x074d74 | 268 |  | 0x1000 | 1 | `www\xmldata\device_management.xml` |
| 130 | 0x074e80 | 0x074f08 | 184 |  | 0x1000 | 3 | `www\xmldata\device_management_all.xml` |
| 131 | 0x074fc0 | 0x075048 | 172 |  | 0x1000 | 0 | `www\xmldata\diagnostic.xml` |
| 132 | 0x0750f4 | 0x07517c | 276 |  | 0x1000 | 3 | `www\xmldata\dynamic_dns.xml` |
| 133 | 0x075290 | 0x075318 | 2136 |  | 0x1000 | 1 | `www\xmldata\Engineer_parameter.xml` |
| 134 | 0x075b70 | 0x075bf8 | 144 |  | 0x1000 | 0 | `www\xmldata\file_share.xml` |
| 135 | 0x075c88 | 0x075d10 | 320 |  | 0x1000 | 1 | `www\xmldata\firewall.xml` |
| 136 | 0x075e50 | 0x075ed8 | 144 |  | 0x1000 | 2 | `www\xmldata\firmware.xml` |
| 137 | 0x075f68 | 0x075ff0 | 320 |  | 0x1000 | 1 | `www\xmldata\internet_access_control.xml` |
| 138 | 0x076130 | 0x0761b8 | 84 |  | 0x1000 | 1 | `www\xmldata\ipt_log.xml` |
| 139 | 0x07620c | 0x076294 | 152 |  | 0x1000 | 2 | `www\xmldata\known_devices.xml` |
| 140 | 0x07632c | 0x0763b4 | 404 |  | 0x1000 | 1 | `www\xmldata\lan.xml` |
| 141 | 0x076548 | 0x0765d0 | 108 |  | 0x1000 | 3 | `www\xmldata\locale.xml` |
| 142 | 0x07663c | 0x0766c4 | 88 |  | 0x1000 | 2 | `www\xmldata\macfilters.xml` |
| 143 | 0x07671c | 0x0767a4 | 1212 |  | 0x1000 | 1 | `www\xmldata\message.xml` |
| 144 | 0x076c60 | 0x076ce8 | 640 |  | 0x1000 | 1 | `www\xmldata\phonebook.xml` |
| 145 | 0x076f68 | 0x076ff0 | 808 |  | 0x1000 | 1 | `www\xmldata\pin_puk.xml` |
| 146 | 0x077318 | 0x0773a0 | 160 |  | 0x1000 | 1 | `www\xmldata\port_filter.xml` |
| 147 | 0x077440 | 0x0774c8 | 196 |  | 0x1000 | 3 | `www\xmldata\port_forwarding.xml` |
| 148 | 0x07758c | 0x077614 | 252 |  | 0x1000 | 3 | `www\xmldata\port_forward_trigger.xml` |
| 149 | 0x077710 | 0x077798 | 4 |  | 0x1000 | 0 | `www\xmldata\post_login.xml` |
| 150 | 0x07779c | 0x077824 | 84 |  | 0x1000 | 3 | `www\xmldata\power_off.xml` |
| 151 | 0x077878 | 0x077900 | 112 |  | 0x1000 | 1 | `www\xmldata\qs_complete.xml` |
| 152 | 0x077970 | 0x0779f8 | 80 |  | 0x1000 | 2 | `www\xmldata\reset.xml` |
| 153 | 0x077a48 | 0x077ad0 | 88 |  | 0x1000 | 2 | `www\xmldata\restore_defaults.xml` |
| 154 | 0x077b28 | 0x077bb0 | 76 |  | 0x1000 | 0 | `www\xmldata\security.xml` |
| 155 | 0x077bfc | 0x077c84 | 200 |  | 0x1000 | 2 | `www\xmldata\set_pin_puk.xml` |
| 156 | 0x077d4c | 0x077dd4 | 836 |  | 0x1000 | 0 | `www\xmldata\statistics.xml` |
| 157 | 0x078118 | 0x0781a0 | 1872 |  | 0x1000 | 1 | `www\xmldata\status1.xml` |
| 158 | 0x0788f0 | 0x078978 | 232 |  | 0x1000 | 2 | `www\xmldata\storage.xml` |
| 159 | 0x078a60 | 0x078ae8 | 2808 |  | 0x1000 | 1 | `www\xmldata\templates.xml` |
| 160 | 0x0795e0 | 0x079668 | 92 |  | 0x1000 | 2 | `www\xmldata\theme.xml` |
| 161 | 0x0796c4 | 0x07974c | 480 |  | 0x1000 | 3 | `www\xmldata\time_setting.xml` |
| 162 | 0x07992c | 0x0799b4 | 7300 |  | 0x1000 | 0 | `www\xmldata\tzdatabase.xml` |
| 163 | 0x07b638 | 0x07b6c0 | 516 |  | 0x1000 | 1 | `www\xmldata\uapxb_wlan_basic_settings.xml` |
| 164 | 0x07b8c4 | 0x07b94c | 900 |  | 0x1000 | 3 | `www\xmldata\uapxb_wlan_security_settings.xml` |
| 165 | 0x07bcd0 | 0x07bd58 | 124 |  | 0x1000 | 2 | `www\xmldata\uapx_wlan_basic_settings.xml` |
| 166 | 0x07bdd4 | 0x07be5c | 264 |  | 0x1000 | 2 | `www\xmldata\uapx_wlan_mac_filters.xml` |
| 167 | 0x07bf64 | 0x07bfec | 456 |  | 0x1000 | 2 | `www\xmldata\uapx_wlan_security_settings.xml` |
| 168 | 0x07c1b4 | 0x07c23c | 140 |  | 0x1000 | 0 | `www\xmldata\upgrade.xml` |
| 169 | 0x07c2c8 | 0x07c350 | 600 |  | 0x1000 | 3 | `www\xmldata\upgrade_firmware.xml` |
| 170 | 0x07c5a8 | 0x07c630 | 112 |  | 0x1000 | 0 | `www\xmldata\upgrade_status.xml` |
| 171 | 0x07c6a0 | 0x07c728 | 124 |  | 0x1000 | 1 | `www\xmldata\ussd.xml` |
| 172 | 0x07c7a4 | 0x07c82c | 2284 |  | 0x1000 | 1 | `www\xmldata\wan.xml` |
| 173 | 0x07d118 | 0x07d1a0 | 92 |  | 0x1000 | 2 | `www\xmldata\wan_get_pc_mac.xml` |
| 174 | 0x07d1fc | 0x07d284 | 552 |  | 0x1000 | 3 | `www\xmldata\webdav_management.xml` |
| 175 | 0x07d4ac | 0x07d534 | 60 |  | 0x1000 | 2 | `www\xmldata\wizard.xml` |
| 176 | 0x07d570 | 0x07d5f8 | 180 |  | 0x1000 | 0 | `www\xmldata\wizard1.xml` |
| 177 | 0x07d6ac | 0x07d734 | 124 |  | 0x1000 | 3 | `www\xmldata\wizard_get_mac.xml` |
| 178 | 0x07d7b0 | 0x07d838 | 124 |  | 0x1000 | 0 | `www\xmldata\wizard_get_pc_mac.xml` |
| 179 | 0x07d8b4 | 0x07d93c | 88 |  | 0x1000 | 2 | `www\xmldata\wizard_pppoe.xml` |
| 180 | 0x07d994 | 0x07da1c | 92 |  | 0x1000 | 2 | `www\xmldata\wizard_static.xml` |
| 181 | 0x07da78 | 0x07db00 | 108 |  | 0x1000 | 3 | `www\xmldata\wizard_wlan.xml` |
| 182 | 0x07db6c | 0x07dbf4 | 192 |  | 0x1000 | 0 | `www\xmldata\wlan.xml` |
| 183 | 0x07dcb4 | 0x07dd3c | 192 |  | 0x1000 | 0 | `www\xmldata\wlan_basic_settings.xml` |
| 184 | 0x07ddfc | 0x07de84 | 156 |  | 0x1000 | 1 | `www\xmldata\wlan_cli_scan.xml` |
| 185 | 0x07df20 | 0x07dfa8 | 656 |  | 0x1000 | 3 | `www\xmldata\wlan_guest1_network_security_settings.xml` |
| 186 | 0x07e238 | 0x07e2c0 | 328 |  | 0x1000 | 0 | `www\xmldata\wlan_mac_filters.xml` |
| 187 | 0x07e408 | 0x07e490 | 220 |  | 0x1000 | 2 | `www\xmldata\wlan_mac_filters_list.xml` |
| 188 | 0x07e56c | 0x07e5f4 | 692 |  | 0x1000 | 3 | `www\xmldata\wlan_primary_network_security_settings.xml` |
| 189 | 0x07e8a8 | 0x07e930 | 156 |  | 0x1000 | 3 | `www\xmldata\wlan_wps.xml` |
| 190 | 0x07e9cc | 0x07ea54 | 176 |  | 0x1000 | 2 | `www\xmldata\wlan_wps_client.xml` |
| 191 | 0x07eb04 | 0x07eb8c | 36 |  | 0x1000 | 3 | `www\xml_action.cgi` |


## 5. Notable findings

### 5.1 There is no web-server binary or shell script in 6.bin

6.bin contains **only** the web document root (`www\...`): 192 files = XML config/default
templates, JSON-ish data tables, PNG/ICO, LZMA-compressed CSS/JS assets, and two 36-byte
CGI stubs. No ELF/ARM executable, no shell script, no archive. The real HTTP server and
CGI engine live in the device firmware, not in this partition (a strings search of the
other partitions 2/4/5/9.bin found no `httpd`/CGI strings either).

* The only "boa" hits are substrings of words like **"Dashboard"** (`mDashboard`, `objdashboard`) in `www\xml\ui_dongle.xml`,
  `www\xml\ui_mifi.xml` and the JS bundle, i.e. they are **not** the Boa web server.
* The only "httpd" hits are configuration items: `www\defaults\admin.xml`:
  ```xml
  <httpd_port>8080</httpd_port>
  ```
  plus the `httpd` data templates in `www\xmldata\admin.xml` / `www\xmldata\config_save.xml`.
* The web UI talks to `/xml_action.cgi?method=get|set&module=duster&file=<name>` — the
  server-side module is called **"duster"**. The two `.cgi` files in the tree
  (`www\login.cgi`, `www\xml_action.cgi`, identical, 36 B: 13×`0`, 20×`1`, 3×`FF`) are
  placeholders/stubs; actual handling is in the firmware's httpd.

### 5.2 Web credentials (cracked) and other default secrets

`www\data\pswd.htdigest` (48 B) — HTTP Digest file, realm `Highwmg`:

```
admin:Highwmg:2633d80c1ab67f5b1b86387181d8f3ec
```

The MD5 `2633d80c1ab67f5b1b86387181d8f3ec` equals `MD5("admin:Highwmg:admin")`, so the
digest password is **`admin`** (user `admin`, realm `Highwmg`). This is consistent with
`www\defaults\admin.xml`:

```xml
<router_user_list_meta>username%password%authority</router_user_list_meta>
<router_user_list>admin%admin%1</router_user_list>
<router_username>admin</router_username>
<router_password>admin</router_password>
```
and also `<httpd_port>8080</httpd_port>`, `<web_wlan_enable>1</web_wlan_enable>`,
`<web_wan_enable>0</web_wan_enable>`, `<session_timeout>1800</session_timeout>`,
`<device_name>FM_U8</device_name>`, `<model_name>LV01</model_name>`,
`<main_chip_name>PXA1802</main_chip_name>`, `<web_version>NZ_MIFI_WEB_V1.05.7.22</web_version>`.

`www\access.htdigest` (104 B) — digest-protected URL map (legacy `www\html\...` paths that
are not present in this image):

```
www\html\home_network\dhcp_settings.html:lan:both
www\html\router\conf_management.html:config_save:both
```

Default Wi-Fi keys, `www\defaults\wlan_primary_security.xml`:

```xml
<ssid_prefix>Mrvl-uAP-X-</ssid_prefix>
<WPA2-PSK><mode>AES-CCMP</mode><key>12345678</key></WPA2-PSK>
<WPA-PSK> ... <key>12345678</key> ...
<Mixed>  ... <key>12345678</key> ...
<WPA2-WPA3> ... <key>12345678</key> ...
<WEP><key1>12345</key1> ...
<WAPI-PSK><key>1234567890</key></WAPI-PSK>
```
(`www\defaults\wlan_settings.xml`: `dual_band_support=1`, `max_clients=8`, channels 1–13,
`wlan_enable=1`.)

Default LAN/DHCP, `www\defaults\lan.xml`:

```xml
<ip>192.168.0.1</ip><mask>255.255.255.0</mask>
<dhcp><start>192.168.0.100</start><end>192.168.0.200</end><lease_time>86400</lease_time></dhcp>
<redirect_url>www.flymodem.com</redirect_url>
<dns_name>www.flymodem.hotspot</dns_name>
<upnp_status>1</upnp_status>
```

TR-069/ACS, `www\defaults\acs.xml` (disabled by default, but the ACS endpoint is
hard-coded — a Reliance Jio ACS URL):

```xml
<tr069>
  <enable>0</enable>
  <acs_url>https://macs.oss.jio.com:8443/ftacs-digest/ACS</acs_url>
  <acs_username>test</acs_username>
  <acs_password>***************</acs_password>
  <conn_name>ftacs</conn_name>
  <conn_psw>ftacs</conn_psw>
  <inform_enable>1</inform_enable>
  <inform_interval>86400</inform_interval>
</tr069>
```

### 5.3 APN / operator data (config files with operator credentials)

`www\data\2_apn.txt` (162 entries), `3_apn.txt`, `4_apn.txt`, `5_apn.txt`, `6_apn.txt`,
`7_apn.txt` are per-region MCC/MNC → APN tables, e.g.:

```
{202,	01,	"Costmote",	"internet"}
{204,	04,	"Vodafone",	"live.vodafone.com",	"0",	"PAP",	"vodafone",	"vodafone"}
{310,	030,	"Centennial",	"private.centennialwireless.com",	"0",	"PAP",	"privuser",	"priv"}
```
Format: `{mcc, mnc, operator, apn[, pdp?, auth, username, password[, ip_type]]}` — some
entries carry **plaintext APN usernames/passwords** (`vodafone/vodafone`,
`orange/orange`, `privuser/priv`, ...).

Other data files: `www\data\mtu.txt` (MCC/MNC → MTU map, e.g. `{46000, 1400}`),
`www\data\psm_white.txt` (`wlan_security,NULL,ssid;` / `wlan_settings,NULL,channel;`),
`www\data\Settings_preferences.xml` (carrier IMS overrides for CMCC/CT/UNICOM, e.g.
`sip:mmtel@conf-factory.ims.mnc000.mcc460.3gppnetwork.org`, `KEY_XCAP_PDP_APN=3gnet`).

### 5.4 Firmware upgrade / OTA logic

The web UI performs a **local firmware upload**, not a cloud OTA. In
`www\static\js\index9.js` (decompressed):

```js
const e=new FormData;
e.append("fupgrade.bin",s.value[0].file),
...
await (async e=>N.post("/xml_action.cgi?Action=Upload&file=upgrade&command=",e,
                       {timeout:15e3,withoutMessage:!0}))(e),
```

* Only files whose extension is `bin` are accepted by the UI
  (`if("bin"!== ...) window.$message?.error(t("system.upgrade.justBinExt"))`).
* Progress is polled with `GET /xml_action.cgi?method=get&file=upgrade_firmware`
  (`timeout:15000`).
* `www\xmldata\upgrade.xml` is a command template:
  ```xml
  <VersionUpgrade><Command>%command%</Command></VersionUpgrade>
  ```
* `www\xmldata\upgrade_firmware.xml` / `defaults\upgrade_firmware.xml` describe SD-card
  upgrade (`sd_upgrade`, `firmware_name#firmware_version#firmware_date#firmware_size`) and
  the webui upgrade state machine (`upgrade_status`, `progress`, `backup_*`, `restore_*`,
  `upgrade_fail_cause`). Default version string: `MIFI3_CP53` (2011/12/28) — an inherited
  template value; the real version is read from `version_num.txt`, which contains a
  commented-out `REL_MRVL_UAPXC_v2.6.0`.
* Other endpoints seen in the JS: `/xml_action.cgi?method=get&file=power_off`,
  `/xml_action.cgi?Action=logout`, `/fm_set_operator`, and generic
  `/xml_action.cgi?method=<get|set>&module=duster&file=<xml>`.

`www\xmldata\control_telnet.xml` exposes a telnet control object
(`<control_telnet><enable_telnet/></control_telnet>`), and `www\xmldata\templates.xml`
contains a "Telnet" port-forward template (23/TCP+UDP).

### 5.5 Web app stack / heritage

The web UI is a Vue 3 + Naive UI SPA (built with Vite/pnpm; the 854 KB
`static\js\.pnpm.js` vendor chunk, per-route chunks, dayjs) with Chinese/English i18n,
served from `/static/...` and `/xml_action.cgi`. Leftovers from a Java-based origin:
`www\WEB-INF\web.xml` (web-app 2.5, welcome-file `index.jsp`, session timeout 30),
`www\WEB-INF\jboss-web.xml`, `www\META-INF\context.xml` (`<Context path="/Calypso"/>` —
"Calypso" is the internal web framework name), RGW-style XML config, `duster` module name,
`NZ_MIFI_WEB` build string. Default theme `go-tone`, default language `cn`.

### 5.6 3.bin contents

* `IMEI.bin` (260 B): ASCII `<厂商模板IMEI>Marvell000SA0067` followed by `U` (0x55) fill
  to 256 B then `00 FF FF FF` — a factory/provisioning template containing an IMEI, vendor
  `Marvell` and model `000SA0067`; `U`-padding suggests a "UUUU…" placeholder.
* `MEP.bin` (2040 B): an SDRAM timing-parameter table (UTF-16LE names
  `SDRAM_S_tAC`, `SDRAM_S_tDQSQ`, `SDRAM_S_tQHS`, … `SDRAM_S_tIH`, each entry with
  32-bit values) — the "MEP" memory-configuration blob, not a SIM personalization file.
* `WlanCalData_ext.conf` (284 B): text hex calibration config beginning
  `01 00 / 0D 00 54 00 / …` (ASCII hex dump of a calibration structure).

### 5.7 Tooling found in the leak (context for repacking/updating)

`crackimei/crackimei.exe` and `toolkit/U8.zip → fastboot0.exe` are the **same binary**
(MD5 `a02e4555150b6e4ec9efe101dea03a23`). It is a small PE32 "fastboot" client that
issues `AT+FILESYSTEM="…"` / `AT+READIMEI="…"` commands and supports
`fastboot0.exe fileSys push <local> <remote>`, `fileSys deleteFile`, `reset` (see
`更新IMEI.bat` / `crackimei.bat`: it pushes `imei.enc` to the device). This confirms the
filesystem is maintained **on the device** — the desktop tool only streams file bytes, so
the record tag/flags/checksum are produced by the target's FS layer, not by a host packer.
`ImeiClient.exe` is a PyInstaller (Python 3.11) GUI (extracted for reference under
`/tmp/fw-fs/imeiclient_extract/`).

---

## 6. Repacking a modified image

A modified image can be produced by re-emitting records in order and recomputing the
Adler-32. Rules that must be honoured:

1. **Superblock**: `FE CA FE CA`, checksum placeholder, `0x00001019` at 0x08, 8 zero
   bytes; total 0x14 bytes.
2. **Records**, back-to-back from 0x14:
   * header: `u16 tag`, `u16 0xCAFE`, `u24 stored_len`, `u8 flags`, `name[0x80]`;
   * payload padded with `0xFF` to a multiple of 4 (store the padded length);
   * keep the original `tag`/`flags` for existing files — they are written by the
     device-side FS and their exact semantics are unknown (§6.1); for new files a
     tag of `0x1000` (web volume, as in 6.bin) and flags `0` is the safest guess;
   * names are backslash paths, ≤127 chars + NUL.
3. Append `DA DA DA DA`.
4. If the partition has a fixed size, fill the remainder with `0xFF`
   (3.bin/7.bin: 0x10000; 6.bin was stored unpadded, no fill needed).
5. Write `Adler-32(image[0x08 : terminator_offset])` at offset 0x04.
6. Alignment: every record header starts at a 4-byte-aligned offset automatically if
   the previous payload was padded to 4; the first record starts at 0x14 (also 4-aligned).

`/tmp/fw-fs/repack_fs.py` implements exactly this and was verified to reproduce all three
original images **byte-for-byte**; `/tmp/fw-fs/parse_fs.py` is the parser
(`python3 /tmp/fw-fs/parse_fs.py` prints the per-record tables).

### 6.1 Open questions / risks

* **`tag` (u16 at record +0x00)** — constant per image for 6.bin (`0x1000`) and 7.bin
  (`0x87AB`), but per-file in 3.bin (`0x0010` IMEI, `0x0015` MEP, `0x0020` WLAN calib).
  It is *not* a checksum of name or data (7.bin's three different names share one tag), and
  *not* the record length. Best hypothesis: a "type/owner/volume" identifier used by the
  reader that consumes those records. Preserve it; do not invent new values blindly.
* **`flags` (u8 at record +0x07)** — values 0–3, uniform distribution, independent of
  compression, name, size and offset; no checksum algorithm matched. Likely a 2-bit
  version/generation counter maintained by the device FS. Preserve it for existing
  files; `0` is a reasonable default for new ones.
* Whether the device validates `tag`/`flags` on read could not be tested (no device).
  A wrong value may make a subsystem ignore its record even though the record chain and
  global checksum stay valid.
* LZMA payloads must remain valid LZMA-alone streams; if you edit a web asset, either
  store it raw (no `.lzma`) or recompress with LZMA-alone (props `0x5d`, 8 MiB dict,
  exact uncompressed size in the header). The FS itself does not record compression.

---

## 7. Artifacts produced

| path | contents |
|------|----------|
| `/tmp/fw-fs/parse_fs.py` | parser (prints superblock + per-record table, can extract) |
| `/tmp/fw-fs/repack_fs.py` | repacker, byte-exact round-trip verified |
| `/tmp/fw-fs/3/`, `/tmp/fw-fs/6/`, `/tmp/fw-fs/7/` | raw extracted payloads, real directory tree (backslashes converted) |
| `/tmp/fw-fs/3.dec/`, `/tmp/fw-fs/6.dec/`, `/tmp/fw-fs/7.dec/` | same, with LZMA payloads transparently decompressed (`.lzma` suffix dropped) |
| `/tmp/fw-fs/listing6.md`, `listing37.md` | generated listings used above |
| `/tmp/fw-fs/imeiclient_extract/` | unpacked PyInstaller archive of `ImeiClient.exe` (tool analysis; includes `toolkit/U8.zip` → `fastboot0.exe`, byte-identical to `crackimei.exe`) |
