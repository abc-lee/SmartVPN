#!/usr/bin/env python3
"""Regenerates data/cn-cidr.txt from APNIC's delegation file.

The list is a data file on purpose: it ships next to the executable (or in
%LOCALAPPDATA%\\SmartVPN) and can be replaced without rebuilding.

    python scripts/gen-cn-ranges.py [--out data/cn-cidr.txt]
"""
import argparse
import ipaddress
import os
import sys
import urllib.request

SOURCE = "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest"


def fetch(path):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    with urllib.request.urlopen(SOURCE, timeout=30) as r:
        return r.read().decode("utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=os.path.join(os.environ.get("TEMP", "."), "apnic.txt"))
    ap.add_argument("--out", default="crates/sv-rules/data/cn-cidr.txt")
    args = ap.parse_args()

    text = fetch(args.cache)
    ranges = []
    v6_nets = []
    for line in text.splitlines():
        parts = line.strip().split("|")
        if len(parts) < 7 or parts[1] != "CN":
            continue
        if parts[2] == "ipv4" and parts[4].isdigit():
            start = int(ipaddress.IPv4Address(parts[3]))
            ranges.append((start, start + int(parts[4]) - 1))
        elif parts[2] == "ipv6" and parts[4].isdigit():
            v6_nets.append(ipaddress.ip_network(f"{parts[3]}/{parts[4]}", strict=False))

    ranges.sort()
    merged = []
    for s, e in ranges:
        if merged and s <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])

    cidrs = []
    for s, e in merged:
        for net in ipaddress.summarize_address_range(
            ipaddress.IPv4Address(s), ipaddress.IPv4Address(e)
        ):
            cidrs.append(str(net))
    v6_cidrs = [str(net) for net in ipaddress.collapse_addresses(v6_nets)]

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="ascii", newline="\n") as f:
        f.write("# CN IPv4+IPv6 ranges, generated from APNIC delegated-apnic-latest\n")
        f.write("\n".join(cidrs + v6_cidrs) + "\n")
    print(
        f"v4 {len(ranges)} records -> {len(merged)} ranges -> {len(cidrs)} CIDRs; "
        f"v6 {len(v6_nets)} records -> {len(v6_cidrs)} CIDRs -> {args.out}"
    )


if __name__ == "__main__":
    sys.exit(main())
