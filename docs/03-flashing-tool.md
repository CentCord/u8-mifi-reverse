# SWDConsole.exe / Marvell PXA1826 (ASR) WTPTP flasher — reverse-engineering report

Target package: `FU8_6.6.6_新方案通刷版本/` ("Flymodem U8", Marvell/ASR PXA1826 4G MiFi)
Primary target: `SWDConsole.exe` 7,695,360 bytes, PE32 i386, MSVC/MFC, WinUSB.
Status: static analysis only. **No device was touched, no network traffic was generated, no
attempt was made to attack the vendor licence server.**

---

## 0. TL;DR

| Question | Answer |
|---|---|
| Firmware images authenticated? | **Yes, per image: SHA-256 digest over the whole payload file**, stored in the TIM record at `record+0x1C` (32 bytes, `record+0x18` = digest length). **Verified in this report by recomputation.** |
| RSA / signature | A **256-byte RSA-2048 (PKCS#1 v1.5) signature block** is appended to the TIM itself (last `0x100` bytes of `1.bin`, `DTim.Primary`, …). The *host tool does not verify it*; the RSA/ECDSA code in the EXE is only used to **sign** TIMs when a private key is supplied in the BLF (not the case here — `Number_of_Keys = 0`, empty key sections). Verification is done by the **device**. |
| What is hashed | The complete payload file (e.g. all 86,740 bytes of `2.bin`), *excluding* a 4-byte Image-ID staging prefix and excluding the trailing 0x100-byte signature block for TIM files. |
| VID/PID | **`0x1286:0x8181`** (`USB\VID_1286&PID_8181`, "ASR WTP_WinUSB … for 1826"); 37 other Marvell/ASR IDs also accepted by the driver INF (see §8). |
| Transport | WinUSB, **two raw bulk pipes only** (first bulk-IN + first bulk-OUT of alt setting 0). **No control transfers at all** — "vendor requests" are tunnelled in-band in the bulk stream. |
| Framing | 3-byte header `{u8 CMD, u8 SEQ, u8 CID}` + command body; response echoes `{CMD,SEQ,CID}` and adds `{u8 status}` + payload. |
| Opcodes found | `0x00` Preamble, `0x20` GetVersion, `0x22` Data, `0x26` SelectImage, `0x27` VerifyImage, `0x2A` DataHeader, `0x37` GetBadBlockInfo, `0x31` (fire-and-forget, no reply). |
| Block size | 16 KiB per Data message (`0x4000` buffer), fast-download package size from target. |
| Loader/FDL blob embedded in EXE | **None.** The EXE contains *no* `.rsrc` section and no embedded PE/7z/LZMA/gzip blob. The first-stage loader is the **OBMI image (`2.bin`)** inside the download package; the "Flasher" / MEP / IMEI files are separate files named by the BLF (`Flasher_Path`, `MEP_File_Path`, `IMEI_File_Path`). 7-Zip is invoked as an *external* `7z.exe` to unpack FBF packages. |
| IMEI tool | `ImeiClient.exe` = PyInstaller Python 3.11 GUI. It calls `https://trx.czcsdn.cn/api/v1.php` with `act=check` / `act=publickey` / `act=issue`, HMAC-SHA256-signed, and receives an **RSA-OAEP encrypted `imei.enc`**. `crackimei.exe` is **byte-identical to the `fastboot0.exe` shipped inside `toolkit/U8.zip`** (MD5 `a02e4555…`) and writes `imei.enc` straight into the device with `fastboot fileSys push` (which is `AT+FILESYSTEM`). It never contacts the server → **fully reimplementable locally** (see §11). |

---

## 1. Artefacts and hashes

| file | size | MD5 | role |
|---|---|---|---|
| `SWDConsole.exe` | 7,695,360 (`0x756C00`) | `ff65334ff11d099068b7e74dde855f8f` | the flasher (this report) |
| `10.bin` | 14,504 | `d1634e2b8e820db099ef3889e33b3906` | BLF text config (the "job file") |
| `1.bin` | 4,700 | `392bf9c50d598f4adf38f0fb2b00c37c` | TIM image, `Image_ID = TIMH` (the flash descriptor that is itself flashed) |
| `2.bin` | 86,740 | — | `OBMI` — first-stage loader / "OBM" |
| `3.bin` | 65,536 | — | `RBLI` |
| `4.bin` | 2,560,000 | — | `OSLO` (main AP boot image, LZMA) |
| `5.bin` | 819,200 | — | `GRBI` (LZMA) |
| `6.bin` | 519,092 | — | `WEBI` (web UI, SquashFS-ish `hsqs`?) |
| `7.bin` | 65,536 | — | `WIFI` |
| `8.bin` | 3,132 | — | `RFBN` (raw LZMA stream, starts `5D 00 00 10 00 00 80 00`) |
| `9.bin` | 65,536 | — | `MADC` (`FALCON_LWG_M13_A0_MSA_1.028.005, 7.2.2021 10:33`) |
| `DKB_timheader.bin` | 4,316 | `35e72c6ba815eccce49d913a69f45819` | template for the **DKB stage TIM** (`Number_of_Images = 2`, BootFlashSig `0x4E414E1E`) |
| `DTim.Primary` | 1,656 | `fdab84b506c5e69ff415ddc9e13d9981` | dual-TIM descriptor, `Image_ID = TIM1`, next `OSLO` |
| `DTim.Recovery` | 1,560 | `b1b1967060155d80107883ca643ab39d` | dual-TIM descriptor, `Image_ID = TIM2` (A/B recovery slot) |
| `Driver/Windows/Drv/WTPTP_WinUSB.inf` (+`Win10/`) | | | WinUSB driver install (see §8) |
| `crackimei/ImeiClient.exe` | 11,624,011 | PyInstaller 3.11 | paid IMEI client |
| `crackimei/crackimei.exe` | 375,808 | `a02e4555150b6e4ec9efe101dea03a23` | **== `toolkit/U8.zip:fastboot0.exe`** |
| `crackimei/crackimei.bat` | 134 | | `crackimei.exe fileSys push ./imei.enc imei.enc` |
| `SWD.log`, `RunSwd.bat`, `PCIROOT(0)#…USB(2).log` | | | run log / launcher / USB trace |

`RunSwd.bat`: `SWDConsole.exe -f 10.bin -n 1 -t 120`.

---

## 2. Tool architecture

### 2.1 RTTI class inventory (all names confirmed as literal RTTI type descriptors in `.rdata`)

```
0x70D320 CIFLSWDexception     0x70D340 CTimLib            0x70D358 CBlfParser
0x70D398 CErdBase             0x70D3B0 CImageMaps         0x70D3CC CKey
0x70D3E0 CECCKey              0x70D3F8 CRSAKey            0x70D410 CDualTimInfoPackage
0x70D434 CAbSystemPackage     0x70D454 CImageDescription  0x70D474 CImageBuilder
0x70D490 CTimDescriptor       0x70D4B0 CAutoBind          0x70D4C8 CEscapeSeq
0x70D4E4 CEscapeSeqV2         0x70D500 CGpioSet           0x70D518 CGpio
0x70D52C CResumeDdr           0x70D548 CTBRXferSet        0x70D564 CXfer
0x70D578 CUart                0x70D58C CUsb               0x70D5A0 CUsbVendorReq
0x70D5BC CConsumerID          0x70D5D8 CDDRInitialization 0x70D5FC CVendorDDRInitialization
0x70D624 CInstructions        0x70D640 CDDROperations     0x70D660 CCoreReset
0x70D67C CTzInitialization    0x70D69C CTzOperations      0x70D6B8 CBbmt
0x70D6CC CGPPInitialization   0x70D6F0 CImageMapInfo      0x70D70C CCustTransferAPInfoSet
0x70D734 CCustTransferAPInfo  0x70D758 CCustModel         0x70D774 CDdrFlashIndexPackage
0x70D798 CExtendedReservedData 0x70D7BC CReservedPackageData 0x70D7E0 CInstruction
0x70D7FC CEncryptKey          0x70D818 CFBF_File         0x70D830 CUploadCfgParser
0x70D850 CDigitalSignature    0x70D974 CFlashDevice       0x70D990 CFlashImage
0x70D9AC CImageConvert        0x70D9C8 CFlasherBinary    0x70D9E8 CUSBDeviceDetection
```

Interpretation: the EXE statically links a copy of the **Marvell "TIMLib"** toolkit
(`CTimLib`, `CTimDescriptor`, `CDualTimInfoPackage`, `CFBF_File`, `CDigitalSignature`,
`CRSAKey`, `CECCKey`) plus the WTPTP USB stack (`CUsb`, `CUsbVendorReq`,
`CUSBDeviceDetection`) and the BLF parser (`CBlfParser`, `CErdBase`, `CExtendedReservedData`,
`CReservedPackageData`, `CAbSystemPackage` = A/B system support).

### 2.2 Modules (function-level, after analysis)

| VA | suggested name | evidence |
|---|---|---|
| `0x4A4D80` | `InitializeBL()` / `CUsbDownload::Init` | prints `"Begin to initialize WTPTPDownload parameter"`, `"Parse DKB Tim image."`, `"Parse FBF Tim image."`, `"InitializeBL WTPTPDownload parameter succeed!"`; opens `\SWD.log`; copies a 0x200C-byte extended-reserved struct |
| `0x4AA4C0` | `CTimDescriptor::ParseTim()` | reads 0x38-byte TIM header, then N records; prints `"Number of Images listed in TIM"`, `"Tim Version is unknown:0X%X"`, `"Tim don't contain ImageId 0X%X"`, `"Tim contains imageId 0X%X, but the image file don't exist."`, `"Find two Tim image in downloadImageList"` |
| `0x4AA470` | `BuildImagePath()` | builds the wide path handed to the downloader |
| `0x4B0080` | `Container::SeekToImage(path, off)` | `fseek(containerFile, off + segment[0])` using a `std::map<wstring, Segments>` (3 segments) |
| `0x4AFCB0` | `Container::ReadImage(path,buf,n)` | `fread` spanning up to 3 segments |
| `0x4A9420` | `CUsb::Open()` | `CreateFileW(GUID-path)` + `WinUsb_Initialize` + `WinUsb_QueryInterfaceSettings(alt 0)` + `WinUsb_QueryPipe` loop |
| `0x4B2A60` / `0x4B2B40` | `WritePipe()` / `ReadPipe()` | `WinUsb_WritePipe(this+9)`, `WinUsb_ReadPipe(this+8)`, overlapped + 100 ms poll |
| `0x4B2C20` | `WtpUsb::Transact()` | dispatch on `CMD`; DeviceIoControl for the legacy `WTPTP.sys`, WinUSB bulk otherwise; retry/echo checking |
| `0x4B1090` | `SendPreamble()` | CMD 0x04/0x00, compares returned 5-byte signature, OBM tag compare, optional `ComparePreambleData` export from a co-located DLL |
| `0x4B1470` | `GetVersion()` | CMD 0x08 |
| `0x4B1B10` | `SelectImage()` | CMD 0x26, returns the `Image_ID` the target asks for |
| `0x4B1CC0` | `VerifyImage()` | CMD 0x27 |
| `0x4B1650` | `GetBadBlockInfo()` | CMD 0x37 |
| `0x4B1E20` | `DataHeader()` | CMD 0x2A |
| `0x4B1FA0` | `Data()` | CMD 0x22 |
| `0x4B2640` | `GetWtpMessage()` (async notification read) | used by `HandlePendingMessages` |
| `0x4B28F0` / `0x4B3300` | `WaitPlatformReady()` / `HandlePendingMessages()` | `"Platform ready status: %X"`, `"Target requested disconnect!!!"` |
| `0x4A9600` | `DownloadImage()` | Preamble → GetVersion → SelectImage → VerifyImage → GetBadBlockInfo → DataHeader → {Data}* |
| `0x4A52C0` | `CUSBDeviceDetection::DeviceDetectWndProc` | `RegisterDeviceNotificationW` for **two** interface GUIDs; `WM_DEVICECHANGE` handling |
| `0x4A7560` / `0x4A82B0` / `0x4A8020` | enumerate / add / remove device | `"Add an WTPTP device: Device %d........"` |

Log strings live in `.rdata` between `0x754100` and `0x75A700`; BLF/TIM keyword tables at
`0x33D7EE`–`0x33F5C0`; boot-flash-signature constants at `0x33F340`–`0x33F598`.

### 2.3 Command line

```
SWDConsole -f <BLF_filename> [-n <multidownload device numbers>] [-t <timeout seconds>] [-u <Physical Address>]
SWDConsole -d <FbfPackage>   [-n …] [-t …] [-u …]
```
(`0x33CA60`, `0x33CB68`). `-f` = BLF mode, `-d` = "FBF compressed package" mode (unpacked with an
external `7z.exe`, `"%s" e "%s" -o"%s" -y` at `0x33D0BC`).

### 2.4 Execution flow (as observed in `SWD.log`)

```
Begin to initialize WTPTPDownload parameter
Prepared download image            <- BLF parsed, temp dir built
Parse DKB Tim image.               <- DKB-stage TIM (2 images)
Number of Images listed in TIM: 2
Parse FBF Tim image.               <- FBF-stage TIM (2 images)
Number of Images listed in TIM: 2
InitializeBL WTPTPDownload parameter succeed!
 please plug in USB device ....    <- waits for VID_1286/PID_8181 + WinUSB GUID
… Preamble / GetVersion / SelectImage / VerifyImage / DataHeader / Data …
Device 1: Download Completed successfully..........
```

So the flash is **two staged downloads**: a *DKB* (boot/download kit — the OBM loader) stage, then
the *FBF* (main firmware) stage. Each stage gets its own TIM.

---

## 3. The BLF file (`10.bin`) — exact spec

Plain ASCII INI, CRLF, 414 lines. Sections and keys (all names are literal strings that also appear
in the EXE's keyword table, so they are authoritative):

```ini
[BLF_Version]      Blf_Version_Number = V3.0.0        ; V2.0.0 / V2.1.0 / V2.2.0 / V3.0.0
[UE_Options]       UE_Boot_Option = 0
[Flash_Properties] Flash_Block_Size = 0x20000
                   Max_Upload_Split_Size = 0x1cff000
                   Max_FBF_Split_Size    = 0x1cff000
                   Max_OTA_Image_Size    = 0x2000000
                   OTA_Image_Split_Size  =
                   Flash_Family   = SPI-NOR         ; SPI-NOR | NAND | ONENAND | EMMC | …
                   Spare_Area_Size = 64
                   Data_Area_Size  = 2048
                   FBF_Sector_Size = 4096
[Flash_Options]    ProductionMode, Skip_Blocks_Number, Erase_All_Flash, Reset_BBT, AB_System
[TIM_Configuration]
                   Number_of_Images = 9
                   Number_of_Keys   = 0
                   Boot_Flash_Signature = 0x5350491B
                   Processor_Type   = PXA1826
                   FFOS_Type        = NONE
                   OEM_UniqueID     = 0x21796B53
                   Issue_Date       = 0x20091029
                   Version          = 0x00030400
                   Trusted          = 1
                   SkipTimBuilder   = 1
[Reserved_Data]                 ; TLV-ish sub-sections, each "Key = value" + End_<name>
   UARTID   Port(FFIDENTIFIER)=0x00004646  Enabled=0x1
   LTWS     LWG only=0x3
   TRFU     Enabled=0x1  Flash_Address=0x005A0000  Magic=0x54524657
   FUSE     Enabled=0x1
[Extended_Reserved_Data]
   Consumer_ID      CID=TBRI  PID=DDR1
   DDR_Initialization  DDR_PID=DDR1 / DDROperations / Instructions
        WRITE=<0xD4015000,0x00000013>   WAIT_FOR_BIT_SET=<addr,mask,timeout>
        AND_VAL=<>  OR_VAL=<>  DELAY=<µs>  WAIT_FOR_BIT_CLEAR=<>
   Image_Maps / Image_Map_Info / …      (2 entries, 1_…/2_…)
[Digital_Signature_Data]        ; Hash_Algorithm_ID=SHA-256  DSA_Algorithm=PKCS1_v1_5_Ippcp
                                ; Key_Size_in_bits=2048  + RSA_Public_Exponent / RSA_System_Modulus
                                ; / RSA_Private_Key  blocks  (ALL EMPTY in this package)
[DTIM_Keys_Data]                ; same, also empty
[Image_List]                    ; the payload table, see §4
```

Recognised `Hash_Algorithm_ID` values: `SHA-160`, `SHA-256`, `SHA-512`
(`0x342720`, `0x342730`, `0x342740`; unknown IDs fall back to SHA-160, `0x34C…`).
Recognised `DSA_Algorithm` values: `PKCS1_v1_5_Caddo`, `PKCS1_v2_1_Caddo`,
`PKCS1_v1_5_Ippcp`, `PKCS1_v2_1_Ippcp`, `ECDSA_256`, `ECDSA_521` (`0x34263C`–`0x3426E0`).
`Processor_Type` strings come from a table (`PXA91x`, `PXA1826`, …).

---

## 4. Image ID encoding and the BLF `[Image_List]` → file mapping

### 4.1 The "reversed" 8-byte name — explained

`Image_ID`s are **ASCII strings packed big-endian into a `u32`** and then stored **little-endian**,
so on disk the 4 characters appear reversed:

```
Image_ID (BLF, hex)   ASCII     on-disk bytes (LE)   reads as
0x54494D48            "TIMH"    48 4D 49 54           "HMIT"      <- also the TIM magic
0x4F424D49            "OBMI"    49 4D 42 4F           "IMBO"
0x52424C49            "RBLI"    49 4C 42 52           "ILBR"
0x4F534C4F            "OSLO"    4F 4C 53 4F           "OLSO"
0x47524249            "GRBI"    49 42 52 47           "IBRG"
0x57454249            "WEBI"    49 42 45 57           "IBEW"
0x57494649            "WIFI"    49 46 49 57           "IFIV"
0x5246424E            "RFBN"    4E 42 46 52           "NBFR"
0x4D414443            "MADC"    43 44 41 4D           "CDAM"
0x54494D31            "TIM1"    31 4D 49 54           "1MIT"
0x54494D32            "TIM2"    32 4D 49 54           "2MIT"
0x50415254            "TRAP"    54 52 41 50           "TRAP"
```

The first record of `1.bin` at `0x38` contains `48 4D 49 54 49 4D 42 4F` = `"HMIT"+"IMBO"` →
`Image_ID = 0x54494D48 (TIMH)`, `Next_Image_ID = 0x4F424D49 (OBMI)`.
That is why `DKB_timheader.bin` shows `"HMITIBKD"` → `TIMH / DKBI` and `DTim.Primary` shows
`"1MITOLSO"` → `TIM1 / OSLO`.

### 4.2 `[Image_List]` (verbatim from `10.bin`, `10.bin` line 297+)

| # | Enable | Tim_Included | Image_ID | Next_Image_ID | Path | Flash_Entry | Load_Addr | Type | ID_Name | Erase_Size | Hash |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 1 | 1 | `0x54494D48` | `0x4F424D49` | `1.bin` | `0x00000000` | `0xD1000000` | RAW | TIMH | — | SHA-256 |
| 2 | 1 | 1 | `0x4F424D49` | `0x52424C49` | `2.bin` | `0x00006000` | `0x07800000` | RAW | OBMI | — | SHA-256 |
| 3 | 1 | 1 | `0x52424C49` | `0x4F534C4F` | `3.bin` | `0x00020000` | `0x07C4F000` | RAW | RBLI | `0x00010000` | — |
| 4 | 1 | 2 | `0x4F534C4F` | `0x47524249` | `4.bin` | `0x00040000` | `0x06000000` | LZMA | OSLO | `0x00320000` | SHA-256 |
| 5 | 1 | 1 | `0x47524249` | `0x57454249` | `5.bin` | `0x00360000` | `0x07E40000` | LZMA | GRBI | `0x000D0000` | — |
| 6 | 1 | 0 | `0x57454249` | `0x57494649` | `6.bin` | `0x00430000` | `0xFFFFFFFF` | RAW | WEBI | `0x00080000` | — |
| 7 | 1 | 0 | `0x57494649` | `0x5246424E` | `7.bin` | `0x004B0000` | `0xFFFFFFFF` | RAW | WIFI | `0x00020000` | — |
| 8 | 1 | 1 | `0x5246424E` | `0x4D414443` | `8.bin` | `0x004D0000` | `0x07A00000` | LZMA | RFBN | `0x00010000` | — |
| 9 | 1 | 1 | `0x4D414443` | `0xFFFFFFFF` | `9.bin` | `0x00570000` | `0xFFFFFFFF` | RAW | MADC | `0x00010000` | — |

Semantics:
* `Image_ID` … `Next_Image_ID` form a **linked list**; the last has `0xFFFFFFFF`. The tool walks this
  chain to validate that the TIM declares exactly the same set of images as the BLF
  (`"Tim don't contain ImageId 0X%X"`, `"Tim contains imageId 0X%X, but the image file don't exist."`).
* `Flash_Entry_Address` = absolute offset in the SPI-NOR flash. Note the layout:
  `0x0` TIMH, `0x6000` OBMI, `0x20000` RBLI, `0x40000` OSLO (`0x320000` long → ends `0x360000`),
  `0x360000` GRBI, `0x430000` WEBI, `0x4B0000` WIFI, `0x4D0000` RFBN, `0x570000` MADC.
* `Tim_Included` = which TIM the image belongs to (`0` = none/raw, `1` = primary TIM,
  `2` = included in **both** TIMs — OSLO is duplicated in primary+recovery, i.e. A/B safe update).
  The EXE rejects an image that would have to be split across two FBF files in trusted mode
  (`"Error:File %s is included in TIM %d in trusted mode, can't be splited to two FBF files."`).
* `Image_Type` ∈ `RAW` | `LZMA` (`SPARSE` also exists, `0x3484F4`). LZMA images are compressed by
  the tool (`CompressSpecLzmaImage`).
* A 4-byte **Image_ID prefix is prepended to every staged image** (`"<TEMP>\SWD-xxxx\temp\<n>_Image_<ID>.bin"`).
  Proof: in `DownloadImage` (`0x4A9600`, around `0x4A998A`)

  ```c
  if (imageId == 0x54494D48 /*TIMH*/ || imageId == 0x50415254 /*TRAP*/)
      size = FileSize();          // whole file transferred
  else
      size = FileSize() - 4;      // skip the 4-byte Image_ID tag
  ```

  and `CTimDescriptor::ParseTim` reads the **first 4 bytes** of each staged file to learn its
  `Image_ID`.

---

## 5. TIM file format (as read by `CTimDescriptor::ParseTim`, `0x4AA4C0`)

All fields **little-endian**. Verified against `1.bin`, `DKB_timheader.bin`, `DTim.Primary`,
`DTim.Recovery`.

```c
/* ---------- TIM header : 0x38 (56) bytes ---------- */
struct TIM_HEADER {                 /* offset  field (BLF key)                     */
    uint32_t Tim_Version;           /* 0x00  Version            = 0x00030400       */
    uint32_t Magic;                 /* 0x04  = 0x54494D48 "TIMH" (file bytes "HMIT") */
    uint32_t Tim_Type;              /* 0x08  = 1                                   */
    uint32_t Issue_Date;            /* 0x0C  Issue_Date        = 0x20091029        */
    uint32_t OEM_UniqueID;          /* 0x10  OEM_UniqueID      = 0x21796B53 "Sky!" */
    uint8_t  reserved1[12];         /* 0x14  zero                                  */
    uint8_t  reserved2[8];          /* 0x20  0xFF*8   (unset Processor_Type / FFOS) */
    uint32_t Boot_Flash_Signature;  /* 0x28  0x5350491B = "SPI"+0x1B  (SPI-NOR)     */
    uint32_t Number_of_Images;      /* 0x2C  N                                     */
    uint32_t reserved3;             /* 0x30  0 or 1                                */
    uint32_t reserved4;             /* 0x34  0 (0x0CB8 in 1.bin / DKB_timheader)   */
};
/* 0x38 … 0x38 + N*recSize  : image records                                */
/* then: reserved-data TLV blocks, image data appendix, and finally a      */
/*       0x100-byte (256) RSA-2048 signature block at the very end.       */
```

`ParseTim` reads the header as a raw 0x38-byte blob and takes `Number_of_Images` from
`blob+0x2C`; the record size depends on `Tim_Version`:

| `Tim_Version` | record size | note |
|---|---|---|
| `0x00030101` … `0x000301FF` | `0x3C` | oldest |
| `0x00030200` … `0x000303FF` | `0x40` | |
| **`0x00030400`** | **`0x60`** | **used by this package** |
| `0x00030500` | `0x6C` | newest |

(Other versions → `"Tim Version is unknown:0X%X"`, `0x756CF8`.)

### 5.1 Record layout, `Tim_Version = 0x00030400` (0x60 bytes)

```c
struct TIM_RECORD_v30400 {                 /* verified field-by-field           */
    uint32_t Image_ID;                     /* +0x00  0x54494D48 "TIMH" etc.     */
    uint32_t Next_Image_ID;                /* +0x04  0xFFFFFFFF terminates      */
    uint32_t Flash_Entry_Address;          /* +0x08  flash offset               */
    uint32_t Load_Address;                 /* +0x0C  RAM load address, 0xFFFFFFFF = n/a */
    uint32_t Erase_Size;                   /* +0x10  defaults to Image_Size if BLF empty */
    uint32_t Image_Size_To_Hash;           /* +0x14  bytes covered by the digest */
    uint32_t Hash_Size;                    /* +0x18  0x20 (32)                  */
    uint8_t  Digest[32];                   /* +0x1C  SHA-256 of the payload     */
    uint8_t  reserved[0x24];               /* +0x3C .. +0x5F, zero              */
};
```

Worked examples (all verified by hexdump):

```
1.bin @0x38   (TIMH) : ID=54494D48 Next=4F424D49 Entry=0x00000000 Load=0xD1000000
                       Erase=0x125C(4700) SizeToHash=0x115C(4444) HashLen=0x20
                       Digest = 00*32   (TIMs are protected by the RSA block, not a digest entry)
1.bin @0x98   (OBMI) : ID=4F424D49 Next=52424C49 Entry=0x00006000 Load=0x07800000
                       Erase=0x152D4 SizeToHash=0x152D4 HashLen=0x20
                       Digest = d1d7b1b5 68a4a772 1f67749c 6ac19ff1
                                9ba4834b 96854f31 4cdea185 3610e3dc
DTim.Primary @0x98 (OSLO): ID=4F534C4F Entry=0x00040000 Load=0x06000000
                       Erase=0x00320000 SizeToHash=0x00271000 HashLen=0x20
                       Digest = 998360b6 bcab3222 4fde7ba5 a2f78d15 …
```

### 5.2 ★ Integrity spec — proven

```
sha256(2.bin) = d1d7b1b568a4a7721f67749c6ac19ff19ba4834b96854f314cdea1853610e3dc
      == TIM record for Image_ID 0x4F424D49 (OBMI) at 1.bin+0x98+0x1C  ✔

sha256(4.bin) = 998360b6bcab32224fde7ba5a2f78d15824c9b80b6978b1bcdf79a601b17d3bc
      == TIM record for Image_ID 0x4F534C4F (OSLO) at DTim.Primary+0x98+0x1C  ✔
```

So: **`Digest = SHA-256(the entire payload file)`**, i.e. the bytes that are actually flashed.
`Image_Size_To_Hash` is that length. For TIM images (`TIMH`) it is `fileSize - 0x100` because the
last 256 bytes are the RSA signature block (see §5.3).

`Hash_Algorithm_ID` is read from the BLF (`SHA-160|SHA-256|SHA-512`) and stored as `Hash_Size`;
`SHA-256 → 32`. The device is what actually enforces the digest during `VerifyImage`.

### 5.3 Signature / key handling

* The `CDigitalSignature`, `CRSAKey`, `CECCKey`, `CEncryptKey` classes and the IPP-CP status string
  `IPPCPHASHERROR` (repeated 8×, e.g. `0x39680C`, `0x3D64F4`, `0x4152B0`, …, `0x5952D8`) prove a
  statically-linked **Intel IPP-CP** crypto core.
* Signing routines named in the binary: `EncryptTimImgWithRSA()`
  (`"Error: Memory allocation for TimBuffer failed in EncryptTimImgWithRSA()!"`, `0x34C528`)
  and `CalcEcdsaSign error in EncryptTimImgWithECDSA.` (`0x34C5E8`).
* Key material is taken from `[Digital_Signature_Data]` / `[DTIM_Keys_Data]`
  (`RSA_Public_Exponent`, `RSA_System_Modulus`, `RSA_Private_Key`, `Key_Size_in_bits`,
  `Modulus_Size_in_bytes`, `Public_Key_Size_in_bytes`, `Key_ID`, `Encrypt_Algorithm_ID`,
  `ECDSA_Public_Key_CompX/Y`, `ECDSA_Private_Key`). **In this package all key bodies are empty and
  `Number_of_Keys = 0`**, so the tool cannot sign — it only *builds* the TIM and (if a key were
  present) would append a 256-byte RSA-2048 PKCS#1 v1.5 signature.
* **No verification code path was found in the host tool.** There is no SHA/RSA *verify* call
  reachable with the bundled BLF; the flow just computes digests and writes them into the TIM.
  Authentication therefore happens **on the device** (PXA1826 BootROM/OBM checks the TIM's RSA
  block and per-image SHA-256 before `VerifyImage`/programming). `Trusted = 1` only changes the
  builder's behaviour (no splitting of an image across two FBF files).
* Trailing 256-byte high-entropy block present at the end of `1.bin` (`0x115C..0x125C`) and
  `DTim.Primary` (`0x578..0x678`) — exactly `Key_Size_in_bits/8 = 2048/8 = 256`. This is the
  signature slot. It is *not* a digest of anything we can recompute without the private key.

---

## 6. FBF / NTIM / SD-TIM files generated by the tool

Generated file names (from `.rdata`):

```
Dkb.bin              0x33F230      DKB_timheader.bin   0x33F28C
FBF_timheader.bin    0x33F240      DKB_ntimheader.bin  0x33F2B0
FBF_Ntimheader.bin   0x33F264      DTim.Single         0x33F2D8
STIM  0x33F2F8   TZII 0x33F304   WTMI 0x33F310   OBMI 0x33F31C   DKBI 0x33F328   FBFD 0x33F334
FBF.bin 0x33F854   FBF_h.bin 0x33F864   <temp>\temp\FBF_h.bin 0x348240
TIM1 0x347B90   TIM4 0x347B9C   TIMH 0x340434
```

* `FBF` = "Flash Binary File" = a container of the LZMA/RAW images; a "compressed package"
  (`-d`) is a 7-Zip archive that is unpacked into `<exe dir>\TmpDownloadPackage`.
* `Ntim` = "N-TIM": the **N**on-trusted / secondary TIM variant (`DKB_ntimheader.bin`,
  `FBF_Ntimheader.bin`), used when `Trusted = 0`; it has no signature block.
* `DTim` = **Dual** TIM. `DTim.Primary` (`Image_ID = TIM1`) and `DTim.Recovery` (`TIM2`) are the
  A/B (primary/recovery) descriptors, consistent with `CAbSystemPackage` and `AB_System = 0`.
* Reserved/extended-reserved data are serialised as a simple **TLV** where the tag is a reversed
  4-char name and the next `u32` is the payload length, e.g. in `1.bin` at `0x278`:
  `"HTPO"` (container), then `"TRAU"`(=`UART`) `len=0x10`, payload `46 46 00 00 01 00 00 00`
  (= `Port=0x4646 "FF"`, `Enabled=1`), `"SWTL"`(=`LTWS`) `len=0x0C`, `"UFRT"`(=`TRFU`) …
  Names seen in the tables: `UART,LTWS,TRFU,FUSE,CIDP,IRBT,…` and the whole
  `ATRB,XZOP,TEEC,ODBT,CRCS,BBCS,MFGP,FGPI,FUSE,BBMT,CITA,LTWS,DDBS,DTYP,OTAI,TRFU` set.

---

## 7. USB / WTPTP protocol

### 7.1 Device identification

* **VID `0x1286` (Marvell/ASR), PID `0x8181` (PXA1826)** from the INF, and confirmed as the pair the
  tool's device-notification handler filters on.
* Windows path: `SetupDiGetClassDevsW(&GUID, …)` + `SetupDiGetDeviceInterfaceDetailW`, then
  `CreateFileW(path, GENERIC_READ|GENERIC_WRITE, FILE_SHARE_READ|WRITE, OPEN_EXISTING,
  FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OVERLAPPED)` and `WinUsb_Initialize`.
* Two interface GUIDs are registered for `WM_DEVICECHANGE`:
  * `{0C8AB63E-040C-428C-8050-1776087AD742}` — **WinUSB** interface GUID (`0x753628`, also in the INF
    under `HKR,,DeviceInterfaceGUIDs`)
  * `{6F40032F-99BE-47C0-B19C-BDB4BF322F49}` — legacy `WTPTP.sys` interface GUID (`0x753618`)

### 7.2 Pipes (WinUSB)

`CUsb::Open` (`0x4A9420`) does `WinUsb_QueryInterfaceSettings(handle, 0 /*alt*/)` then loops
`WinUsb_QueryPipe` over `bNumEndpoints`; **the first bulk endpoint with bit 7 set becomes the IN
pipe (stored at obj+8) and the first bulk endpoint with bit 7 clear becomes the OUT pipe
(obj+9)**. No other endpoint numbers are assumed. **WinUsb_ControlTransfer is never imported** —
there are literally no control transfers; everything (including "vendor requests") is bulk.

Bulk I/O uses overlapped I/O with a manual-reset event; `WaitForSingleObject(…, 100 ms)` polling and
`WinUsb_AbortPipe` for cancellation. `read usb timeout.` / `Write usb timeout` messages appear at
`0x75A00C` / `0x759FA8`.

### 7.3 Framing

Every message is a flat byte buffer written to the bulk-OUT pipe in one `WinUsb_WritePipe`:

```c
/* request */
struct WTP_CMD {
    uint8_t  CMD;      /* +0  opcode                                  */
    uint8_t  SEQ;      /* +1  rolling sequence byte (obj+20, ++)       */
    uint8_t  CID;      /* +2  "command id"/channel, 0 in all observed commands */
    uint8_t  body[];   /* +3  command specific                        */
};
/* response (read into a 0x4006-byte buffer) */
struct WTP_RSP {
    uint8_t  CMD;      /* +0  must echo WTP_CMD.CMD                   */
    uint8_t  SEQ;      /* +1  must echo WTP_CMD.SEQ                   */
    uint8_t  CID;      /* +2  must echo WTP_CMD.CID                   */
    uint8_t  Status;   /* +3  0 = ACK, 1 = NACK                       */
    uint8_t  Flag;     /* +4  bit0 = "platform-ready pending"         */
    uint8_t  ErrLen;   /* +5  number of trailing status bytes         */
    uint32_t ErrCode;  /* +6  error/message code (LE, printed as %X)  */
};
```

Evidence (`0x4B2C20`):

```c
if (a3[2] == a2[2] && *a3 == *a2 && a3[1] == a2[1])  return 1;
fwprintf(log, L"\n\nWriteUSB wtptp return status is not consistent with send CMD");
fwprintf(log, L"\n\tWtpCommand: CMD:0x%x,SEQ:0x%x,CID:0x%x", a3[0],a3[1],a3[2]);
fwprintf(log, L"\n\tWtpRetStatus: CMD:0x%x,SEQ:0x%x,CID:0x%x", a2[0],a2[1],a2[2]);
if (++v14 > 20) { "WriteUSB met xact error exceeded 20 times"; return 0; }   /* SEQ-mismatch retry = 20, 100 ms apart */
if (++v13 == 10){ "WriteUSB error code in GetLastError: %d"; return 0; }      /* hard I/O retry = 10, 100 ms apart */
```

and `if (*a3 == 49) return 1;` — **CMD 0x31 is fire-and-forget: no response is read.**

### 7.4 Opcodes (only those actually observed in the download path)

Opcodes were read off the actual instruction stream (the Hex-Rays argument mapping for these
`__userpurge` functions is misleading — e.g. it rendered `push 8` / `push 1Eh` as parameters).

| CMD | function (VA) | request | response | notes |
|---|---|---|---|---|
| `0x00` | `SendPreamble` (`0x4B1090`) | **4 B: `00 D3 02 2B`** | 1030 B | The 4 request bytes are the initial value of a DWORD constant **`0x2B02D300`**; the reply must match at `[0],[1],[2],[4]` ⇒ `00 D3 02 <status> 2B`. Bytes 1..3 of the request can be overridden by the BLF `[Usb Vendor Request]` block (flag at `pParams+187`, 4-byte pattern at `pParams+252`) — `"Customized preamble ......"`. Reply `[5]` = length of the OBM tag, `[6..]` = OBM tag bytes, compared against the tool's own OBM info (`"OBM is  mismatch with this tool!!!"` / `"OBM don't support this tool"`); an optional export `ComparePreambleData` is imported from a co-located DLL. Disasm: `push 406h` / `push 4` / `lea edi,[ebp+var_501C]` at `0x4B1137`. |
| `0x20` | `GetVersion` (`0x4B1470`) | **8 B: `20 00 00 00 00 00 00 00`** | 30 B | request DWORD `var_4810 = 0x20`, `var_480C = 0` (`0x4B14AD`/`0x4B14B7`). `"GetVersion return NACK"`; errcode = `u32` at `+6` |
| `0x26` | `SelectImage` (`0x4B1B10`) | **8 B: `26 00 00 00 00 00 00 00`** | 10 B | response `+6..+9` = `u32 Image_ID` **requested by the target** |
| `0x27` | `VerifyImage` (`0x4B1CC0`) | **9 B: `{27 00 00 00, 01 00 00 00, u8 arg}`** | 6 B | `arg == 1` → `"Image asked for by target does not exist!"` |
| `0x37` | `GetBadBlockInfo` (`0x4B1650`) | **8 B: `37 00 00 00 00 00 00 00`** | 0x4E B | response `+6` = `u32 TotalBadBlocks`, `+10` = `u32 TotalBlocks`; 0x48 bytes cached at `pDev+6672` |
| `0x2A` | `DataHeader` (`0x4B1E20`) | **12 B**: `{2A, seq, u16 flags, u32 = 4, u32 size}` | 10 B | `flags` high byte = `4` when "multi/fast download"; `pDev+576` = fast-download enable |
| `0x22` | `Data` (`0x4B1FA0`) | **`8 + n`**: `{22, seq, 00 00, u32 n, payload[n]}` | 6 B | `n ≤ 0x4000` (16 KiB). `pDev+580` = "last block" flag |
| `0x31` | *(special)* | — | none | `if (*a3 == 49) return 1;` — **fire-and-forget, no reply read** |

The `switch(*a3)` inside `0x4B2C20` (`0x4B2C51`) whitelists
`0x00, 0x20, 0x22, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2A, 0x2B, 0x2C, 0x2D, 0x30, 0x31, 0x32, 0x33,
0x34, 0x35`; anything else ⇒ `"An UNKNOWN command type was received! CMD = 0x%X"`.
`0x22` (DATA) maps to a **different** legacy IOCTL (`0x2237E0`) than the rest (`0x2237E4`) — the
`WTPTP.sys` driver multiplexes DATA separately. `0x2D`…`0x35` are the bootloader/secure-boot
extension commands (fuse read, JTAG re-enable, secure-boot state, …) reachable from other threads
(`GetDeviceBootType`, `ReEnableJTAG`, `ReadFuseInfo`).

### 7.5 Handshake / sequencing (from `DownloadImage`, `0x4A9600`)

```
for each stage in [DKB, FBF]:
    if (stage.needsPreamble):
        SendPreamble()                 # CMD 0x00, 4-byte pattern 00 D3 02 2B
        WaitPlatformReady()            # poll GetWtpMessage until Flag&1 && status==2
        GetVersion()                   # CMD 0x20
    HandlePendingMessages()
    loop:
        SelectImage()                  # CMD 0x26 -> target tells us which Image_ID it wants
        payload = staged_file(imageId) # skip 4-byte tag unless TIMH/TRAP
        VerifyImage(arg)               # CMD 0x27
        if (imageId == 0x57454249 "WEBI" || imageId == 0x57494649 "WIFI") && pParams[196] && !pParams[189]:
            GetBadBlockInfo()          # CMD 0x37, only when BadBlockRate check is enabled
        DataHeader(size)               # CMD 0x2A
        while (remaining) {
            n = min(0x4000 or fastPkgSize, remaining)
            Data(n, buf)               # CMD 0x22, re-sent with ++SEQ every 0x4000 bytes
        }
    until the target stops asking for images
```

* Progress/percent callbacks use `sub_4A3730(cmd=5|10, …)`, i.e. the console prints
  `"Device %d: Download percentage is %d"` and `"Device %d: Download completed successfully........."`.
* Abort: `SetEvent(pDev->hExit)`, `WinUsb_AbortPipe`, `"Abort in WriteUsb"`.
* Errors use `sub_4A3B60(msg, code)` → notification strings (`"WTPTP Error: %s : Errorcode is 0x%X"`).
* Bad-block/CRC side files written next to the log: `\bbcs.txt` (0x33C57C) and `\crcs.txt`
  (0x33C790) with `"0x%08x-0x%08x"` ranges, plus `"Flash Info: TotalBadBlocks = %d, Total Blocks = %d"`.
* `"*******NOTE:: Fast Download is NOW activated!"` — an optional pipelined mode where a worker
  thread (`sub_4A7220`) feeds the pipe while the main thread waits on events; the target announces
  the package size in the DataHeader response. Legacy `WTPTP.sys` cannot do it
  (`"Old Wtptp driver ,Not support fast download"`, `"Error:Please update your WTPTP.sys to support
  Fast Download!!!!"`). A reimplementation can simply use the non-fast (sequential) path.

---

## 8. Bundled INF / driver report

`Driver/Windows/Drv/WTPTP_WinUSB.inf` and the identical `…/Win10/WTPTP_WinUSB.inf`:

```
Class          = USB
ClassGUID      = {36FC9E60-C465-11CF-8056-444553540000}
Provider       = %ProviderName%      -> "ASR HeFei Branch"
DriverVer      = 02/03/2021, 1.4.0.0
CatalogFile    = WinUSB\WTPTP_WinUSB_{i386,amd64}.cat
Include/Needs  = winusb.inf / WINUSB.NT
KmdfLibraryVersion = 1.9
DeviceInterfaceGUIDs = "{0C8AB63E-040C-428C-8050-1776087AD742}"
```

Hardware IDs accepted (x86 and x64 identical). `0x1286` = Marvell, `0x2ECC` = ASR,
`0x8086` = Intel, `0x19D2` = ZTE:

```
1286:8130 (1802)   1286:8181 (1826) <- THE PXA1826 MiFi
2ECC:3001 (1802S)  2ECC:3002  2ECC:3003
19D2:1491 (ZTE OBM)
1286:8170 1286:8164 1286:8102 1286:8111 1286:8189 1286:8165 1286:8175 8076:e001
1286:8112 1286:8167 1286:8182 1286:8105 1286:8174 1286:8117 1286:8106 1286:8113
8086:d001 1286:8101 8086:c001 1286:8103 1286:8115 1286:8104 1286:8128 1286:812a
1286:8100 1286:8129 1286:8114 1286:8118 1286:8116
```

(Note the INF contains one typo: PID `8105` is mapped twice, the second one intended as `8106`.)

Bundled binaries: `WinUSBCoInstaller.dll`, `WdfCoInstaller01007/01009.dll`,
`WUDFUpdate_01007/01009.dll`, catalogs `wtptp_winusb_i386.cat` / `wtptp_winusb_amd64.cat`,
and `Driver/Windows/DrvInstaller.exe`, `DrvInstaller_x64.exe`.

**For macOS/Linux you do not need any of this** — just bind a libusb/IOKit driver to
`1286:8181` (interface 0, alt 0, first bulk IN + first bulk OUT).

---

## 9. Extracted blob inventory

| blob | where | what |
|---|---|---|
| — | — | **No embedded loader/FDL in `SWDConsole.exe`.** Sections are `.text .idata .rdata .data` (no `.rsrc`, no overlay); a scan for `MZ…PE\0\0`, `7z`, `PK\x03\x04`, gzip and XZ signatures finds **zero** embedded executables/archives. |
| `2.bin` = `OBMI` | download package, `Flash_Entry 0x6000`, `Load 0x07800000` | **first-stage download loader ("OBM")** — 86,740 B, ARM, entry `EA000016` (`B +0x58`); this is the closest thing to an "FDL". Sent after the preamble so the target can accept the rest. |
| `1.bin` = `TIMH` | `Flash_Entry 0x0` | TIM descriptor *as an image* (header + 6 records + reserved TLV + 256-byte RSA slot) |
| `DKB_timheader.bin` / `FBF_timheader.bin` / `DKB_ntimheader.bin` / `FBF_Ntimheader.bin` | generated | TIM templates (signed variants) / NTIM templates (unsigned) |
| `DTim.Primary` / `DTim.Recovery` / `DTim.Single` / `STIM` | generated | A/B slot TIM descriptors / single TIM / "secure TIM" |
| `FBF.bin`, `FBF_h.bin`, `FBF<n>_h.bin` | generated in `<temp>` | FBF body / FBF header(s) |
| `BinFile.bin`, `<n>_Image_<ID>.bin` | `<temp>\SWD-<pid>\temp\` | staged images (4-byte Image_ID prefix + payload), LZMA-compressed if `Image_Type = LZMA` |
| `\7z.exe`, `\Programme.exe`, `<exe dir>\marvellswd_testfile` | external, expected in tool dir | 7-Zip CLI used to unpack `-d` packages; nothing embedded |
| `Driver/Windows/Drv/WinUSB/{i386,amd64}/*.dll` | driver co-installers | WinUSB/WDF redistributables |

`Flasher` / `MEP` / `IMEI` binaries are **not embedded** — they are named by the BLF
(`Flasher_Path`, `MEP_File_Path`, `IMEI_File_Path` under `Tavor Flasher Properties`, `0x33DE98`,
`0x33DE5C`, `0x33DE78`) and class `CFlasherBinary` loads them from disk.

---

## 10. `crackimei/` analysis

### 10.1 `ImeiClient.exe` — PyInstaller one-file (Python 3.11, x86-64)

Fully extracted (CArchive + PYZ). Relevant application modules: `client_app.pyc` (Tk GUI),
`license_client.pyc`, `toolkit.pyc`. Embedded data: `assets/*`, `toolkit/{F1,M1,M2,M7,M7_Pro,
M8,M8_Pro,U8}.zip`, `libcrypto-1_1.dll`, `libssl-1_1.dll`, `python311.dll`.

**Network protocol** (all from `license_client`):

```
DEFAULT_ENDPOINT = https://trx.czcsdn.cn/api/v1.php
POST, Content-Type: application/json, Accept: application/json
User-Agent: ImeiClient/1.2   Cache-Control: no-cache
body = {"act": <"check"|"publickey"|"issue">, "imei": "...", "iat": …, "nonce": …, "ts": …,
        "sign": <HMAC>}
sign = HMAC_SHA256(secret, "issue|IMEI|iat|nonce|ts").hexdigest()   # secret from config.json
                                                                    # (%APPDATA%\ImeiClient\config.json)
```

* `act=check` → `{authorized, remaining, expires_at, server_time}` (quota/expiry gate).
* `act=publickey` → PEM RSA public key (cached; server may rotate it, `BAD_PUBKEY`).
* `act=issue`  → `{enc: base64}` — **`imei.enc` = RSA-OAEP (SHA-1/MGF1) encryption of the IMEI
  payload with that public key**, ciphertext length 256 (RSA-2048).
* Anti-replay: `iat`/`ts` are compared against server time, which the client synchronises from the
  HTTP `Date:` response header (`TIME_WINDOW`, `BAD_IAT`, `REPLAY` errors). `nonce` = 16 random
  bytes hex from `urandom`.
* Error codes: `NOT_AUTHORIZED, QUOTA_EXHAUSTED, EXPIRED, DISABLED, BAD_SIGN, TIME_WINDOW,
  BAD_IMEI, BAD_IAT, REPLAY, DB_ERROR, SERVER_ERROR, BAD_JSON, BAD_PUBKEY, BAD_ENC, BAD_URL,
  BAD_CONFIG, HTTP_ERROR, NETWORK, UNKNOWN`.
* TLS is verified normally (`ssl.create_default_context`); the only exception is a
  `_create_unverified_context` path for `http://`/`127.0.0.1`/`localhost` (dev mode).

**Toolkit** (`toolkit.pyc`): `toolkit/<MODEL>.zip` contains
`fastboot0.exe` + `更新IMEI.bat` (and a placeholder for `imei.enc`); `extract_bundle()` writes them
to a temp dir and `build_bundle()` substitutes the model name / placeholder text in the `.bat`.

### 10.2 The actual IMEI write = vendor-patched `fastboot`

`toolkit/U8.zip` → `更新IMEI.bat`:

```bat
@echo off
fastboot0.exe fileSys deleteFile imei.meta
fastboot0.exe fileSys push ./imei.enc imei.enc
fastboot0.exe reset
pause
```

`fastboot0.exe` (375,808 B, `\fastboot\Release\fastboot.pdb`, MFC) is an **ASR/Marvell fork of
Android fastboot** with these extra commands:

```
channelSwitch COM0|USB          throughMode COM0|COM1        readAppInfo / readAppVer
readImei / read imei            readNV <ItemID>               clearCalFlag 0|1
flash app|appExt|logoPart …     setFotaInfo / setLogo         writeSignData ap|boot|cp|ft <file>
fileSys deleteFile <name>       fileSys push <src> <dst>      reset
```

Its transport is USB **or** UART **or TCP** (`WSAStartup`, `"Connect tcp failed!"`,
`"Fastboot channel switch to USB/Uart0"`). The `fileSys`/`readImei`/`flash` operations are
implemented as **AT commands** — the literal command strings are in the binary:

```
AT+FILESYSTEM="   AT+READIMEI="   AT+FLASHAPP="   AT+READNV="   AT+RESET="
AT+READPUBKEY="   AT+READSECSTATE="   AT+SECUREBOOT="   AT+SETLOGO="   AT+DELETELOGO="
AT+MERCURYVERSION="   AT+AUTORUN="   AT+POWEROFF="   AT+RUN_APP="
```

(`"Push file %d byte"`, `"Download data to logo partition %d byte"`, `"Get logo data fail!"`,
`"signature fail!"` for `writeSignData`.)

### 10.3 The "crack"

`crackimei.exe` is **bit-identical** to the `fastboot0.exe` from `toolkit/U8.zip`
(MD5 `a02e4555150b6e4ec9efe101dea03a23`, 375,808 bytes both). Therefore
`crackimei\crackimei.bat` is just a re-run of the vendor's own flashing step with a **pre-obtained
`imei.enc`**:

```
crackimei.exe fileSys push ./imei.enc imei.enc
```

without ever calling `trx.czcsdn.cn`. The value-add of the paid client is only (a) producing a
valid `imei.enc` for *your* IMEI (RSA-OAEP to the server's key) and (b) the quota. Nothing in the
local path validates a licence, so **the write itself is locally replayable**:

* If you already have a valid `imei.enc` → replay the three fastboot commands; done. No key.
* To build a *new* `imei.enc` yourself you need either the RSA private key (server-only) or to find
  whether the device's `AT+FILESYSTEM`-written `imei.enc` is actually decrypted/authenticated by the
  modem firmware (the `deleteFile imei.meta` step strongly implies `imei.meta` is the thing that
  would reject/regenerate it — deleting it is the bypass).
* Cleanest local reimplementation: speak `AT+FILESYSTEM` directly to the modem's AT port
  (or reimplement `fileSys push` over fastboot/USB) and write the payload you want — no vendor key,
  no remote service. **Nothing here requires breaking the server; the device-side check is what
  matters, and `imei.meta` deletion is the documented-in-batch bypass.**

Note: `ImeiClient.exe` also contains `toolkit` zips for M1/M2/M7/M7_Pro/M8/M8_Pro/U8 — all identical
`fastboot0.exe`, only the `.bat`/model name differs.

---

## 11. Reimplementation plan (macOS / Linux, libusb)

### 11.1 Feasibility: **yes**, and simpler than the original

The only Windows-specific parts are device discovery (SetupDi + the interface GUID) and WinUSB.
Everything on the wire is two bulk pipes with a trivial header. There are **no control transfers**
and **no driver IOCTLs** in the WinUSB path (the `DeviceIoControl(0x2237E4/0x2237E0)` path is only
for the legacy `WTPTP.sys` driver).

### 11.2 Concrete steps

1. **Image preparation (offline, no device)** — port `CTimDescriptor`/`CImagBuilder`:
   * parse `10.bin` (INI) → `Image_List` table;
   * for each `Enable=1` image: read the payload, `LZMA`-compress if `Image_Type = LZMA`
     (`lzma.compress(format=FORMAT_ALONE, filters=[{id:LZMA_FILTER_LZMA1, dict_size:0x800000,
     lc:3,lp:0,pb:2}])` — `8.bin`'s header `5D 00 00 10 00 00 80 00` shows `lc=3,lp=0,pb=2`,
     dict `0x00800000`), compute `SHA-256`, build the `TIM_RECORD_v30400` array, prepend a
     4-byte `Image_ID` tag to the staged file;
   * build the TIM (`TIMH`) file: header + records + reserved TLV + (optional) 0x100-byte
     signature slot; put it at `Flash_Entry 0x0`;
   * if you do **not** have a signing key, either (a) flash an *unsigned*/NTIM variant if the
     target accepts it (`Trusted = 0` → `NTIM`), or (b) keep the existing vendor `1.bin`/`TIMH`
     and only replace the payload that it already describes (its SHA-256 entries must then be
     updated — which invalidates the 0x100-byte RSA block, so (a) or a key is required).
2. **Device discovery** — `libusb_get_device_list`, match `idVendor == 0x1286 && idProduct == 0x8181`
   (also accept `2ECC:3001/3002/3003`, `19D2:1491`). Detach kernel driver if any, `libusb_claim_interface(0)`.
3. **Endpoint discovery (do not hard-code)** — walk the endpoint descriptors of altsetting 0 and take
   the **first bulk IN** and **first bulk OUT**; copy the exe's policy exactly.
4. **Timeout / retry policy** — bulk writes with a 100 ms `WaitForSingleObject` equivalent and
   `AbortPipe` on cancel; **retry on `{CMD,SEQ,CID}` echo mismatch up to 20 times, 100 ms apart**;
   retry hard I/O errors up to 10 times, 100 ms apart. Log mismatches with the exact same
   `WtpCommand/WtpRetStatus CMD/SEQ/CID` triple so field debugging matches the vendor log.
5. **Handshake**
   ```
   write(00 D3 02 2B)                                    # preamble, exactly 4 bytes
   read(1030); assert rsp[0]==0x00 && rsp[1]==0xD3 && rsp[2]==0x02 && rsp[4]==0x2B
              rsp[3] = status (0 = OK); rsp[5] = OBM-tag len; rsp[6..] = OBM tag
   write(20 00 00 00 00 00 00 00); read(30)               # GetVersion (CMD 0x20)
   loop {
     write(26 00 00 00 00 00 00 00); read(10)              # SelectImage (CMD 0x26)
     imageId = LE32(rsp+6)                                 # what the target wants
     if (imageId == 0xFFFFFFFF) break
     write(27 00 00 00 01 00 00 00, arg); read(6)          # VerifyImage (CMD 0x27)
     write(2A, seq, 00, flags, 04 00 00 00, LE32(size)); read(10)   # DataHeader
     for (off=0; off<size; off+=n) {                       # Data, n<=0x4000
        n = min(0x4000, size-off)
        write(22, seq++, 00 00, LE32(n)) + payload[off:off+n]; read(6)
     }
   }
   ```
   (`flags` high byte = 4 only for the fast-download/multi path; use 0 for the safe sequential path.
   Response `+3` is the ACK byte: 0 = ACK, 1 = NACK. Response `+4` bit0 is pre-set to 1 by the host
   so that a device that does not report "platform ready" is treated as ready.)
6. **Which images to send first** — reproduce the two-stage order: **DKB stage first** (TIMH +
   OBMI/DKBI, `Flash_Entry 0x0`/`0x6000`), let the device reset into the loader, then the **FBF
   stage** (the remaining images). Because the device *asks* for each `Image_ID` via `SelectImage`,
   a robust client can simply loop until the target stops asking.
7. **Sanity checks** — verify each `SelectImage` response ID exists in your TIM; recompute the
   SHA-256 of every payload you build and compare with your own TIM table (the device will compare
   too and NACK).
8. **Optional bad-block/CRC bookkeeping** — implement `0x37` GetBadBlockInfo and write
   `bbcs.txt` / `crcs.txt` in the same format if you want byte-identical logs.

### 11.3 Known gaps / risks to validate on hardware

* The exact semantics of record field `+0x10` (`Erase_Size`) default when the BLF leaves it empty —
  observed to default to the image size.
* The constant 0x100 subtraction on `Image_Size_To_Hash` for *TIM* images is confidently the RSA
  signature block, but the device's exact expectation for the unsigned case is worth one experiment.
* `0xFFFFFFFF` `Load_Address` means "no RAM load" (raw flash only) — do not try to send it.
* `Trusted = 1` + empty key sections: the shipped package is *unsigned*, so the target in this
  configuration either is in an unlocked security state or accepts the vendor's existing
  `1.bin` signature block. Confirm the secure-boot state before designing a repack strategy
  (`AT+READSECSTATE` / `AT+SECUREBOOT` on the AT port will tell you).
* The fast-download pipelined mode (events + worker thread) was **not** fully reversed; the
  sequential path is functionally sufficient.

---

## 12. Evidence index (addresses in the analysed IDB, image base `0x400000`)

Strings (`.rdata`):
```
0x7542E0 "\nParse DKB Tim image.\n"              0x75436C "\nParse FBF Tim image.\n"
0x756B40 "Find two Tim image in downloadImageList"
0x75416C "\SWD.log"                             0x7541B8 "Begin to initialize WTPTPDownload parameter\n"
0x7543F8 "InitializeBL WTPTPDownload parameter succeed!\n"
0x756C08 "Number of Images listed in TIM: %d"    0x756C50 "Number of Images listed in TIM is %d, but provide image number is"
0x756CF8 "\nTim Version is unknown:0X%X\n"       0x756D18 "Tim don't contain ImageId 0X%X, imageFile:%s"
0x756D78 "Tim contains imageId 0X%X, but the image file don't exist."
0x75A198 "\n\nWriteUSB wtptp return status is not consistent with send CMD"
0x75A218 "\n\tWtpCommand: CMD:0x%x,SEQ:0x%x,CID:0x%x"
0x75A270 "\n\tWtpRetStatus: CMD:0x%x,SEQ:0x%x,CID:0x%x"
0x759360 "\nWriteUsb false in SendPreamble\n"    0x7593A4 "\n Preamble return wrong status"
0x759510 "\nOBM is  mismatch with this tool!!!"  0x7594D4 "\nOBM don't support this tool"
0x7595D8 "GetVersion return NACK \n"             0x759A58 "  Error: SelectImage returned a NACK!"
0x759B58 "  Error: VerifyImage returned a NACK!" 0x759AF0 "\nError: Image asked for by target does not exist!\n"
0x759C64 "  Error: Data returned a NACK!"        0x759D8C "\nError: Data returned a NACK!\n"
0x7596B8/0x759708 GetBadBlockInfo write / error  0x7597D0 "\nTotalBadBlocks: %d, Total Blocks: %d"
0x756240 "Error: CreateFile failed with error %d" 0x756294 "WinUsb_Initialize Error 0x%x"
0x7562D0 "WinUsb_QueryInterfaceSettings Error 0x%x"
0x759FA8 / 0x759F68 write-pipe timeouts          0x75A00C / 0x759FD0 read-pipe timeouts
0x756798 "\n*******NOTE:: Fast Download is NOW activated!\n"
0x756968 "Data CMD failed 2890" 0x7568C4 "Data CMD failed 2770" 0x756908 "Data CMD failed 2820"
0x354610 " WTPTP is not match with Fast Download..."  0x354338 "Error:Please update your WTPTP.sys …"
0x33F340..0x33F598  boot-flash-signature constant table (0x5350491C…0x4E414E01, 0x434C4B45 "CLKE",
                    0x44445247 "DDRG", 0x44445254 "DDRT", 0x44445243 "DDRC", 0x46524551 "FREQ")
0x33D7EE..0x33F1B4  BLF/DTIM keyword table (all keys quoted in §3/§4)
0x342720/0x342730/0x342740 "SHA-160"/"SHA-256"/"SHA-512"
0x34263C..0x3426E0 DSA_Algorithm strings       0x34C528 "…EncryptTimImgWithRSA()!"
0x34C5E8 "CalcEcdsaSign error in EncryptTimImgWithECDSA."
```

Data:
```
0x70D320..0x70D9E8  RTTI type descriptors (§2.1)
0x753618 GUID {6F40032F-99BE-47C0-B19C-BDB4BF322F49}  (legacy WTPTP.sys interface)
0x753628 GUID {0C8AB63E-040C-428C-8050-1776087AD742}  (WinUSB interface)
```

Binary: `ff65334ff11d099068b7e74dde855f8f`, SHA-256 `359722f3801276f6185f17e43af1e403c36ecc817c9dbd9f22f9c3e317ad94ac`.

---

## 13. Caveats

* IDA's Hex-Rays gives approximate parameter lists for `__userpurge`/`__usercall` functions; the
  *field offsets* quoted above were cross-checked against raw hexdumps of the real TIM files and
  against the BLF, so they are solid. Decompiler-generated argument names are not.
* The `0x4AA4C0` parser reads image data through a `std::map<wstring, Segments>` container index
  (`0x4B0080`/`0x4AFCB0`); the on-disk staging layout (`<temp>\SWD-<pid>\temp\<n>_Image_<ID>.bin`
  with a 4-byte ID prefix) is **inferred** from `FileSize()-4` in `DownloadImage` plus the
  `%d_Image_%s` naming strings — it is not visible in any file shipped in the package.
* The `DTim.Primary` / `DTim.Recovery` files in the folder are *pre-built*; their digests happen to
  match the shipped `4.bin`, `2.bin` exactly, so they were produced from this same payload set.
* No dynamic/runtime analysis was performed (no device, no VM, no Windows host available).
