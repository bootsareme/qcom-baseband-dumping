'''
  The other scripts can be run on a workstation after the QMDL file is copied out, 
  but this script MUST be executed on the Android target. See README.md for detailed
  guidance.
'''
import os
import struct
import sys

def hdlc(pkt: bytes) -> bytes:
    crc = 0xFFFF
    for b in pkt:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    raw = pkt + struct.pack("<H", crc ^ 0xFFFF)

    out = bytearray()
    for b in raw:
        if b in (0x7D, 0x7E):
            out.extend((0x7D, b ^ 0x20))
        else:
            out.append(b)
    out.append(0x7E)
    return bytes(out)

def build_mask(equip: int, items: list[int]) -> bytes:
    items = sorted(set(items))
    last = max(items) + 1
    mask = bytearray((last + 7) // 8)
    for item in items:
        mask[item >> 3] |= 1 << (item & 7)
    header = struct.pack("<B3xIII", 0x73, 3, equip, last)
    return hdlc(header + mask)

def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "/sdcard/diag_logs/Diag.cfg"

    profiles = {
        # 0x1: Generic / IMS / Vocoder / IP Data
        0x1: [
            0x01EB,  # 0x11EB: Data Protocol Logging (DPL / raw IP)
            0x0568,  # 0x1568: IMS RTP packet / payload
            0x0569,  # 0x1569: IMS SIP message
            0x056A,  # 0x156A: IMS RTP / RTCP
            0x056B,
            0x056C,
            0x056D,
            0x056E,
            0x056F,
            0x07F2,
            0x0830,  # 0x1830: Vocoder / audio packet
            0x0831,  # 0x1831: Vocoder / audio packet
            0x0832,  # 0x1832: Vocoder / audio packet
        ],
        # 0x4: WCDMA
        0x4: [0x0005, 0x0125, 0x0127, 0x012F],
        # 0x5: GSM
        0x5: [0x012F, 0x0130, 0x0134, 0x01FC],
        # 0x7: UMTS
        0x7: [0x0130, 0x0131, 0x0135, 0x013A],
        # 0xB: LTE
        0xB: [
            0x0060, 0x0061, 0x0062,                  # MAC / RACH
            0x0081, 0x0087, 0x0091, 0x0097,          # RLC
            0x00A0, 0x00A4, 0x00B0, 0x00B4,          # PDCP
            0x00C0, 0x00C1, 0x00C2,                  # RRC
            0x00E0, 0x00E1, 0x00E2, 0x00E3,          # ESM
            0x00EA, 0x00EB, 0x00EC, 0x00ED,          # EMM
            0x017F, 0x0180, 0x0197,                  # Serving / Neighbor Meas
        ],
    }

    out_dir = os.path.dirname(out_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    with open(out_path, "wb") as f:
        f.write(hdlc(b"\x60\x01"))
        for equip, items in profiles.items():
            f.write(build_mask(equip, items))
            print(f"Equipment {equip:#x}: {len(items)} items")

    print(f"Created: {out_path} ({os.path.getsize(out_path)} bytes)")

if __name__ == "__main__":
    main()
