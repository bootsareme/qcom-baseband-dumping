#!/usr/bin/env python3
import struct
import sys

def wrap_eth_ip_udp(rtp_bytes: bytes, direction: int) -> bytes:
    if direction == 0:
        src_ip, dst_ip = b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02"
        src_port, dst_port = 50000, 50002
    else:
        src_ip, dst_ip = b"\x0a\x00\x00\x02", b"\x0a\x00\x00\x01"
        src_port, dst_port = 50002, 50000

    udp_len = 8 + len(rtp_bytes)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    ip_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, ip_len, 0, 0, 64, 17, 0, src_ip, dst_ip
    )
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    return eth_hdr + ip_hdr + udp_hdr + rtp_bytes

def main():
    if len(sys.argv) != 3:
        print(f"Usage: python3 {sys.argv[0]} <input.qmdl> <output_rtp.pcap>")
        sys.exit(1)

    in_file, out_file = sys.argv[1], sys.argv[2]
    data = open(in_file, "rb").read()

    # Standard Ethernet PCAP global header (DLT_EN10MB = 1)
    pcap_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

    packets = []
    i, n = 0, len(data)
    while i < n - 28:
        if data[i] == 0x10:
            more, len1, len2, log_code = struct.unpack_from("<BHHH", data, i + 1)
            total_len = len1 + 4
            if 24 <= len1 <= 8192 and len1 == len2 and i + total_len <= n:
                if log_code == 0x1568:
                    payload = data[i + 16 : i + total_len]
                    rtp_off = None
                    for off in range(4, min(32, len(payload) - 12)):
                        b0 = payload[off]
                        pt = payload[off + 1] & 0x7F
                        if (b0 & 0xC0) == 0x80 and 96 <= pt <= 127:
                            rtp_off = off
                            break
                    if rtp_off is not None:
                        direction = payload[1] & 0x01
                        frame = wrap_eth_ip_udp(payload[rtp_off:], direction)
                        ts_us = len(packets) * 20000
                        pkt_hdr = struct.pack(
                            "<IIII",
                            ts_us // 1_000_000,
                            ts_us % 1_000_000,
                            len(frame),
                            len(frame),
                        )
                        packets.append(pkt_hdr + frame)
                i += total_len
                continue
        i += 1

    with open(out_file, "wb") as f:
        f.write(pcap_hdr)
        f.writelines(packets)

    print(f"Exported {len(packets)} IMS RTP packets to {out_file} (DLT 1)")

if __name__ == "__main__":
    main()
