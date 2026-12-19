# qcom-baseband-dumping
Generate Wireshark-compatible PCAPs of Qualcomm Snapdragon 215's baseband traffic.

# Qualcomm Baseband & VoLTE/IMS Capture Guide (QM215 / Snapdragon)

This toolkit captures raw Qualcomm DIAG modem logs (`.qmdl`)—including LTE/UMTS/GSM signaling, IMS SIP (`0x1569`), IMS RTP media (`0x1568`), vocoder frames (`0x1830`–`0x1832`), and IP/DPL data (`0x11EB`)—and converts them into Wireshark-readable `.pcap` files.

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
Extract `0x1568` IMS RTP packets from your `.qmdl` into a standard Ethernet/IPv4/UDP capture:

```bash
python3 qmdl2rtp.py diag_log_YYYYMMDD_HHMMSS.qmdl ims_rtp_streams.pcap
```

1. **Force UDP to Decode as RTP:**
   * Open `ims_rtp_streams.pcap` in Wireshark (extracted voice frames appear as uniform-length UDP packets—e.g., 70 bytes at `a=ptime:20` for 20 ms frames).
   * **Right-click** any packet > **Decode As...** > change the **Current** column from `UDP` to **`RTP`**, then click **OK**.
2. **Match the Dynamic Payload Type (`PT`) to the Negotiated Codec:**
   * Note the `PT` number in Wireshark's `Info` column (for example, `DynamicRTP-Type-115`).
   * *(Note on SIP Offer/Answer)*: Dynamic payload types are directional—your phone's `INVITE` SDP (`s=QC VOIP`) may offer one `PT` (e.g., `127`), while the carrier's `200 OK` answer assigns another `PT` (e.g., `115`) for the same codec. Check both the `INVITE` and `200 OK` SDP `a=rtpmap` lines in `full_baseband.pcap` (`sip contains "rtpmap"`):

| Codec | Typical Offer / Answer `PT` | `a=rtpmap` / `a=fmtp` Signature | Wireshark Protocol Setting |
| :--- | :--- | :--- | :--- |
| **EVS (16 kHz)** | `127` / `115` | `EVS/16000/1` (`br=5.9-13.2`) | **EVS** > `EVS dynamic payload type` = `<PT>` |
| **AMR-WB (Bandwidth-Efficient)** | `102` | `AMR-WB/16000/1` (no `octet-align`) | **AMR** > `AMR-WB dynamic payload type` = `<PT>` (uncheck Octet-aligned) |
| **AMR-WB (Octet-Aligned)** | `103` | `AMR-WB/16000/1` (`octet-align=1`) | **AMR** > `AMR-WB dynamic payload type` = `<PT>` (check Octet-aligned) |
| **AMR-NB (8 kHz)** | `104` / `105` | `AMR/8000/1` | **AMR** > `AMR dynamic payload type` = `<PT>` |
| **DTMF Tones** | `96` / `97` | `telephone-event/16000` or `/8000` | **RTP Event** > `Payload Type` = `<PT>` |

3. **Apply the Codec Preference in Wireshark:**
   * Open **Edit > Preferences > Protocols** (or **Wireshark > Settings** on macOS), select **EVS** or **AMR** per the table above, enter your capture's `PT` number (e.g., `115`), and click **OK**. Wireshark will immediately dissect the raw payload into codec frames.
4. **Group & Analyze Streams:**
   * Go to **Telephony > RTP > RTP Streams** to view Uplink (Tx) and Downlink (Rx) separated by SSRC, along with packet counts, jitter, and packet loss.
   * Select a stream and click **Analyze > Play Streams** to inspect the waveform and play back audio.
     * *Playback Note:* Wireshark natively decodes **AMR / AMR-WB** audio directly to your speakers. For **EVS**, Wireshark dissects all frame headers and bitrates, though the RTP Player renders a silent waveform due to EVS patent licensing—to listen to EVS streams, extract the 33-byte EVS 13.2 kbps speech frames directly from your `.qmdl` with `qmdl2evs.py` (see the **Optional: Decoding EVS Streams** section below) and decode them with the 3GPP EVS reference decoder (`EVS_dec`).

---

## Optional: Decoding EVS (`PT=115`) Streams to `.wav` on Linux
Because Wireshark dissects EVS headers without an audio decoder, extract the `0x1568` EVS speech frames directly from your `.qmdl` into separate Uplink/Downlink `.evs` files using `qmdl_to_evs.py`, then decode them with the 3GPP TS 26.443 reference decoder (`EVS_dec`):

### 1. Build `EVS_dec` (One-Time Setup)
```bash
wget https://www.3gpp.org/ftp/SPecs/archive/26_series/26.443/26443-j00.zip
unzip 26443-i00-ANSI-C_source_code.zip 
cd c-code && make -j$(nproc)
```

### 2. Extract `.evs` Streams & Convert to Playable `.wav`
```bash
# Extracts call_audio_tx.evs (Uplink) and call_audio_rx.evs (Downlink)
python3 qmdl2evs.py diag_log_YYYYMMDD_HHMMSS.qmdl call_audio

# Decode both streams with EVS_dec
./c-code/EVS_dec -mime 16 call_audio_tx.evs call_audio_tx.raw
./c-code/EVS_dec -mime 16 call_audio_rx.evs call_audio_rx.raw

# Wrap into playable .wav file (mixed mono)
ffmpeg -f s16le -ar 16000 -ac 1 -i call_audio_tx.raw \
       -f s16le -ar 16000 -ac 1 -i call_audio_rx.raw \
       -filter_complex "[0:a][1:a]amix=inputs=2:duration=longest:normalize=0[a]" -map "[a]" \
       call_audio_mono.wav
```

---

## Optional: Control-Plane-Only PCAP Export via SCAT
If you only need standard cellular control-plane signaling (RRC, NAS, MAC, and SIP) and don't care about raw IMS RTP media (`0x1568`) or vocoder frames (`0x1830`–`0x1832`), you can convert the `.qmdl` directly into a standard GSMTAP `.pcap` using [SCAT](https://github.com/fgsect/scat) without needing `qmdl2pcap.py` or `qcdiag.lua`:

```bash
scat -t qc -d diag_log_YYYYMMDD_HHMMSS.qmdl -F baseband.pcap
```
* `-t qc`: Specifies Qualcomm chipset log format.
* `-d`: Input `.qmdl` dump file.
* `-F`: Output `.pcap` file path (open directly in Wireshark with zero extra plugin setup).

