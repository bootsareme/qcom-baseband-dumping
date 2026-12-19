# qcom-baseband-dumping
Generate Wireshark-compatible PCAPs of Qualcomm Snapdragon 215's baseband traffic.

# Qualcomm Baseband & VoLTE/IMS Capture Guide (QM215 / Snapdragon)

This toolkit captures raw Qualcomm DIAG modem logs (`.qmdl`)—including LTE/UMTS/GSM signaling, IMS SIP (`0x1569`), IMS RTP media (`0x1568`), vocoder frames (`0x1830`–`0x1832`), and IP/DPL data (`0x11EB`)—and converts them into Wireshark-readable `.pcap` files.

## Files in This Toolkit
* **`gen_diag_cfg.py`** — Generates the binary `Diag.cfg` log-mask configuration.
* **`qmdl2pcap.py`** — Wraps *every* raw DIAG record from `.qmdl` into a `DLT 147` (`User 0`) `.pcap` without dropping media or internal records.
* **`qmdl2rtp.py`** — Extracts `0x1568` IMS RTP packets from `.qmdl` and wraps them in synthetic Ethernet/IPv4/UDP headers (`DLT 1`) so Wireshark groups and plays the voice streams.
* **`qcdiag.lua`** — Wireshark Lua dissector that parses Qualcomm DIAG headers and hands SIP, LTE RRC, and LTE NAS records to Wireshark's native dissectors.

---

## Step 1: Root the Phone & Open a Root Shell
1. Root your device (Magisk / KernelSU) and enable USB Debugging (or use Termux + `tsu`/`sudo`).
2. Open a shell on the device (`adb shell` or Termux) with root privileges and `python3` available.

---

## Step 2: Generate `Diag.cfg`
Run `gen_diag_cfg.py` as root to generate the binary mask file:

```bash
sudo python3 gen_diag_cfg.py
```

* **Output location:** By default, this deposits the mask file at:
  ```text
  /sdcard/diag_logs/Diag.cfg
  ```
* *(Optional)* You can pass a custom destination path as an argument: `sudo python3 gen_diag_cfg.py /path/to/Diag.cfg`.

---

## Step 3: Start & Stop Baseband Capture (`diag_mdlog`)
Because Android `LD_PRELOAD` hooks (such as Termux's `libtermux-exec.so`) can interfere with vendor binaries, unset `LD_PRELOAD` and invoke `/vendor/bin/diag_mdlog` through `/system/bin/sh`.

### Start Capture
```bash
sudo /system/bin/sh -c 'unset LD_PRELOAD; /vendor/bin/diag_mdlog -f /sdcard/diag_logs/Diag.cfg -o /sdcard/diag_logs/capture -s 50'
```
* `-f`: Path to the `Diag.cfg` mask file.
* `-o`: Output directory for `.qmdl` logs.
* `-s 50`: Max log segment size in MB (`50` MB).

Make your test call or run your cellular test while this process runs in the foreground.

### Stop Capture
Split your `tmux` pane (or open a second shell session) and send the graceful kill signal so `diag_mdlog` flushes its buffers cleanly:

```bash
sudo /system/bin/sh -c 'unset LD_PRELOAD; /vendor/bin/diag_mdlog -k'
```

### Locate Your Capture File
Your finished baseband log will be saved at:
```text
/sdcard/diag_logs/capture/diag_log_YYYYMMDD_HHMMSS.qmdl
```
Pull this `.qmdl` file to your PC via `adb pull` or USB transfer.

---

## Step 4: Install the Wireshark Lua Dissector (`qcdiag.lua`)
1. Open Wireshark on your PC and go to **Help > About Wireshark > Folders**.
2. Double-click the **Personal Lua Plugins** directory path to open it.
3. Copy **`qcdiag.lua`** into that folder.
4. *(If you previously mapped `User 0 (DLT=147)` to `data` in **Edit > Preferences > Protocols > DLT_USER**, remove that row so `qcdiag.lua` handles `wtap.USER0` directly.)*
5. Press **Ctrl+Shift+L** (or click **Analyze > Reload Lua Plugins**) to activate the dissector.

---

## Step 5: Convert `.qmdl` to `.pcap` on Your PC

### A. Full Baseband Inspection (Signaling + Raw Records)
Convert the entire `.qmdl` without dropping any records:
```bash
python3 qmdl2pcap.py diag_log_YYYYMMDD_HHMMSS.qmdl full_baseband.pcap
```
Open `full_baseband.pcap` in Wireshark. Useful display filters:
* **All SIP messages (`0x1569`):** `sip` (or `qcdiag.logcode == 0x1569`)
* **LTE Tower RRC (`0xB0C0`):** `lte-rrc` (or `qcdiag.logcode == 0xb0c0`)
* **LTE NAS EMM/ESM (`0xB0E0`–`0xB0ED`):** `nas-eps`
* **IMS RTP media records (`0x1568`):** `qcdiag.logcode == 0x1568`
* **Vocoder speech frames (`0x1830`–`0x1832`):** `qcdiag.logcode >= 0x1830 && qcdiag.logcode <= 0x1832`

### B. Grouped & Playable VoLTE RTP Streams
Extract `0x1568` IMS RTP packets into a standard Ethernet/IPv4/UDP capture:
```bash
python3 qmdl2rtp.py diag_log_YYYYMMDD_HHMMSS.qmdl ims_rtp_streams.pcap
```
1. Open `ims_rtp_streams.pcap` in Wireshark and note the **Payload Type** number on the RTP packets (commonly `96` or `97` for AMR-WB).
2. Go to **Edit > Preferences > Protocols > AMR** and set **AMR-WB dynamic payload type** to match that number.
3. Open **Telephony > RTP > RTP Streams** to see Uplink and Downlink grouped by SSRC, view jitter/packet loss, and click **Analyze > Play Streams** to listen to the audio.

---

## Optional: Control-Plane-Only PCAP Export via SCAT
If you only need standard cellular control-plane signaling (RRC, NAS, MAC, and SIP) and don't care about raw IMS RTP media (`0x1568`) or vocoder frames (`0x1830`–`0x1832`), you can convert the `.qmdl` directly into a standard GSMTAP `.pcap` using [SCAT]([https://github.com](https://github.com/fgsect/scat) without needing `qmdl_to_pcap.py` or `qcdiag.lua`:

```bash
scat -t qc -d diag_log_YYYYMMDD_HHMMSS.qmdl -F ~/Documents/baseband.pcap
```
* `-t qc`: Specifies Qualcomm chipset log format.
* `-d`: Input `.qmdl` dump file.
* `-F`: Output `.pcap` file path (open directly in Wireshark with zero extra plugin setup).

