#!/usr/bin/env python3
import struct
import sys

DIR_LABELS = {
    0x09: "tx",  # Uplink (microphone -> network)
    0x08: "rx",  # Downlink (network -> earpiece)
}

def main():
    if len(sys.argv) != 3:
        print(f"Usage: python3 {sys.argv[0]} <input.qmdl> <out_prefix>")
        sys.exit(1)

    in_file, prefix = sys.argv[1], sys.argv[2]
    data = open(in_file, "rb").read()

    # Separate streams by Qualcomm direction/channel byte (payload[1])
    streams = {}
    i, n = 0, len(data)
    while i < n - 60:
        if data[i] == 0x10:
            more, len1, len2, log_code = struct.unpack_from("<BHHH", data, i + 1)
            total_len = len1 + 4
            if 56 <= len1 <= 8192 and len1 == len2 and i + total_len <= n:
                if log_code == 0x1568:
                    payload = data[i + 16 : i + total_len]
                    if len(payload) >= 73:
                        direction = payload[1]
                        seq = struct.unpack_from("<H", payload, 4)[0]
                        speech_len = struct.unpack_from("<H", payload, 16)[0]
                        if speech_len == 33 and 40 + speech_len <= len(payload):
                            evs_frame = payload[40 : 40 + speech_len]
                            streams.setdefault(direction, []).append((seq, evs_frame))
                i += total_len
                continue
        i += 1

    for direction, frames in sorted(streams.items()):
        # Sort by RTP sequence number (handling 16-bit wrap if needed)
        frames.sort(key=lambda x: x[0])
        label = DIR_LABELS.get(direction, f"dir_{direction:02x}")
        out_name = f"{prefix}_{label}.evs"
        with open(out_name, "wb") as f:
            # 3GPP TS 26.445 MIME header + 1 channel
            f.write(b"#!EVS_MC1.0\n" + struct.pack("!I", 1))
            for _, frame in frames:
                # 0x04 = EVS Primary 13.2 kbps ToC byte followed by 33-byte frame
                f.write(b"\x04" + frame)
        print(f"Wrote {len(frames)} frames to {out_name}")

if __name__ == "__main__":
    main()
