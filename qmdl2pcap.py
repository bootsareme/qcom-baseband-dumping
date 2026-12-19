#!/usr/bin/env python3
import struct
import sys

def main():
    if len(sys.argv) != 3:
        print(f"Usage: python3 {sys.argv[0]} <input.qmdl> <output.pcap>")
        sys.exit(1)

    in_file, out_file = sys.argv[1], sys.argv[2]
    data = open(in_file, "rb").read()

    # Standard PCAP global header with Link-Layer Type 147 (DLT_USER0)
    pcap_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 147)

    packets = []
    i, n = 0, len(data)
    while i < n - 16:
        if data[i] == 0x10:
            more, len1, len2, log_code = struct.unpack_from("<BHHH", data, i + 1)
            total_len = len1 + 4
            if 12 <= len1 <= 8192 and len1 == len2 and i + total_len <= n:
                record = data[i : i + total_len]
                pkt_hdr = struct.pack("<IIII", 0, len(packets), len(record), len(record))
                packets.append(pkt_hdr + record)
                i += total_len
                continue
        i += 1

    with open(out_file, "wb") as f:
        f.write(pcap_hdr)
        f.writelines(packets)

    print(f"Wrote {len(packets)} raw DIAG records to {out_file} (DLT 147)")

if __name__ == "__main__":
    main()
