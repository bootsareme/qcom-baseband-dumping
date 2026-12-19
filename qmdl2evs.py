#!/usr/bin/env python3
import struct
import sys

DIR_LABELS = {
    0x09: "tx",  # Uplink (microphone -> network)
    0x08: "rx",  # Downlink (network -> earpiece)
}

EVS_SIZE_TO_TOC = {
    6:  0x0C,  # EVS Primary SID (2.4 kbps, 6 bytes)
    7:  0x00,  # EVS Primary 2.8 kbps (7 bytes)
    18: 0x01,  # EVS Primary 7.2 kbps (18 bytes)
    20: 0x02,  # EVS Primary 8.0 kbps (20 bytes)
    24: 0x03,  # EVS Primary 9.6 kbps (24 bytes)
    33: 0x04,  # EVS Primary 13.2 kbps (33 bytes)
    41: 0x05,  # EVS Primary 16.4 kbps (41 bytes)
    61: 0x06,  # EVS Primary 24.4 kbps (61 bytes)
}

def unwrap_seq(frames):
    """Sort frames by 16-bit RTP sequence number, handling 65535 -> 0 wrap-around."""
    if not frames:
        return frames
    # Sort by arrival first to track wrap-around epoch cleanly
    frames.sort(key=lambda x: x[0])
    unwrapped = []
    epoch = 0
    prev_seq = frames[0][1]
    for diag_ts, rtp_seq, speech_len, frame in frames:
        if prev_seq - rtp_seq > 32768:
            epoch += 65536
        elif rtp_seq - prev_seq > 32768 and epoch >= 65536:
            epoch -= 65536
        unwrapped.append((epoch + rtp_seq, speech_len, frame))
        prev_seq = rtp_seq
    unwrapped.sort(key=lambda x: x[0])
    return unwrapped

def main():
    if len(sys.argv) != 3:
        print(f"Usage: python3 {sys.argv[0]} <input.qmdl> <out_prefix>")
        sys.exit(1)

    in_file, prefix = sys.argv[1], sys.argv[2]
    data = open(in_file, "rb").read()

    seen = set()
    streams = {}
    i, n = 0, len(data)
    while i < n - 44:
        if data[i] == 0x10:
            more, len1, len2, log_code = struct.unpack_from("<BHHH", data, i + 1)
            total_len = len1 + 4
            if 40 <= len1 <= 8192 and len1 == len2 and i + total_len <= n:
                if log_code == 0x1568:
                    payload = data[i + 16 : i + total_len]
                    # Only accept standard version 0x0c speech/SID records
                    if len(payload) >= 40 and payload[0] == 0x0C:
                        direction = payload[1]
                        rtp_seq = struct.unpack_from("<H", payload, 2)[0]
                        ssrc = struct.unpack_from("<I", payload, 4)[0]
                        speech_len = struct.unpack_from("<H", payload, 16)[0]

                        if speech_len in EVS_SIZE_TO_TOC and 40 + speech_len <= len(payload):
                            key = (direction, ssrc, rtp_seq)
                            if key not in seen:
                                seen.add(key)
                                diag_ts = struct.unpack_from("<Q", data, i + 8)[0]
                                evs_frame = payload[40 : 40 + speech_len]
                                streams.setdefault(direction, []).append((diag_ts, rtp_seq, speech_len, evs_frame))
                i += total_len
                continue
        i += 1

    if not streams:
        print("No matching EVS 0x1568 frames found.")
        return

    for direction, frames in sorted(streams.items()):
        ordered = unwrap_seq(frames)
        label = DIR_LABELS.get(direction, f"dir_{direction:02x}")
        out_name = f"{prefix}_{label}.evs"

        with open(out_name, "wb") as f:
            f.write(b"#!EVS_MC1.0\n" + struct.pack("!I", 1))
            for _, speech_len, frame in ordered:
                toc = EVS_SIZE_TO_TOC[speech_len]
                f.write(bytes([toc]) + frame)

        print(
            f"Wrote {len(ordered)} clean frames ({len(ordered) * 0.02:.1f}s) to {out_name}"
        )

if __name__ == "__main__":
    main()
