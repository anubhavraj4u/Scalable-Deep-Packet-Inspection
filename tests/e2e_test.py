#!/usr/bin/env python3
"""End-to-end test: generate traffic, run the engine, verify the output pcap.

Usage: e2e_test.py <path/to/dpi_engine> <path/to/generate_test_pcap.py>
"""
import os
import struct
import subprocess
import sys
import tempfile

ENGINE, GENERATOR = sys.argv[1], sys.argv[2]
RULES = ["--block-app", "YouTube", "--block-app", "TikTok", "--block-ip", "192.168.1.50",
         "--block-domain", "facebook.com", "--log-domain", "github.com"]
failures = 0


def check(cond, msg):
    global failures
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        failures += 1


def read_pcap(path):
    with open(path, "rb") as f:
        data = f.read()
    assert struct.unpack("<I", data[:4])[0] == 0xA1B2C3D4
    off, pkts = 24, []
    while off < len(data):
        sec, usec, incl, _ = struct.unpack("<IIII", data[off:off + 16])
        pkts.append((sec + usec / 1e6, data[off + 16:off + 16 + incl]))
        off += 16 + incl
    return pkts


def flow_of(frame):
    """(src_ip, src_port, dst_ip, dst_port, proto) or None for non-IPv4."""
    off = 14
    etype = struct.unpack("!H", frame[12:14])[0]
    if etype == 0x8100:
        etype = struct.unpack("!H", frame[16:18])[0]
        off = 18
    if etype != 0x0800:
        return None
    ihl = (frame[off] & 15) * 4
    proto = frame[off + 9]
    src = ".".join(map(str, frame[off + 12:off + 16]))
    dst = ".".join(map(str, frame[off + 16:off + 20]))
    if proto in (6, 17):
        sp, dp = struct.unpack("!HH", frame[off + ihl:off + ihl + 4])
        return src, sp, dst, dp, proto
    return src, 0, dst, 0, proto


def run(args):
    return subprocess.run([ENGINE] + args, capture_output=True, text=True)


with tempfile.TemporaryDirectory() as tmp:
    src = os.path.join(tmp, "in.pcap")
    subprocess.run([sys.executable, GENERATOR, "-o", src], check=True, capture_output=True)
    inp = read_pcap(src)

    outputs = {}
    for name, extra in [("single", ["--single-thread"]), ("mt_2x2", []), ("mt_1x1", ["--lbs", "1", "--fps", "1"]),
                        ("mt_3x3", ["--lbs", "3", "--fps", "3"])]:
        out = os.path.join(tmp, name + ".pcap")
        log = os.path.join(tmp, name + ".csv")
        r = run([src, out] + RULES + ["--log-file", log] + extra)
        check(r.returncode == 0, f"{name}: engine exits 0")
        outputs[name] = (out, log, r.stdout)

    ref = open(outputs["single"][0], "rb").read()
    for name in ("mt_2x2", "mt_1x1", "mt_3x3"):
        check(open(outputs[name][0], "rb").read() == ref, f"{name}: output identical to single-threaded run")

    out = read_pcap(outputs["mt_2x2"][0])
    times = [t for t, _ in out]
    check(times == sorted(times), "output keeps input packet order")

    flows = [flow_of(f) for _, f in out]
    check(not any(fl and ("192.168.1.50" in (fl[0], fl[2])) for fl in flows),
          "no packet to/from blocked IP 192.168.1.50 (TCP and ICMP)")

    def packets_with(ip, port):
        return [fl for fl in flows if fl and ((fl[0], fl[1]) == (ip, port) or (fl[2], fl[3]) == (ip, port))]

    yt = packets_with("142.250.185.110", 443)
    yt_tcp = [fl for fl in yt if fl[4] == 6]
    check(len(yt_tcp) == 3, f"YouTube flow: only the 3 handshake packets pass (got {len(yt_tcp)})")
    check(any(fl[4] == 17 for fl in yt), "QUIC (UDP/443) to the same YouTube IP is a separate flow and passes")
    check(len(packets_with("99.86.0.100", 443)) == 3, "TikTok flow blocked after Client Hello")
    check(len(packets_with("157.240.1.35", 443)) == 3, "facebook.com domain rule blocks Facebook")
    check(len(packets_with("157.240.1.174", 443)) == 11, "Instagram is NOT blocked by facebook.com rule")
    check(len(packets_with("142.250.185.99", 443)) == 3, "googlevideo.com classified as YouTube and blocked")
    check(len(packets_with("162.159.135.232", 443)) == 12, "split Client Hello (Discord) flow forwarded")
    check("discord.com                  -> Discord" in outputs["mt_2x2"][2],
          "SNI of the split Client Hello reassembled across 2 TCP segments")
    check(len(packets_with("140.82.112.3", 443)) == 11, "VLAN-tagged flow forwarded")
    check(any(f[12:14] == b"\x08\x06" for _, f in out), "ARP frame forwarded untouched")

    stdout = outputs["mt_2x2"][2]
    check("FP1 processed:" in stdout and "FP1 processed:                        0" not in stdout,
          "load balancing: FP1 receives packets")
    check("FP2 processed:                        0" not in stdout, "load balancing: FP2 receives packets")
    fwd = int(stdout.split("Forwarded:")[1].split()[0])
    drop = int(stdout.split("Dropped:")[1].split()[0])
    check(fwd + drop == len(inp), "forwarded + dropped == total packets")
    check(fwd == len(out), "forwarded count == packets in output file")

    log = open(outputs["mt_2x2"][1]).read().splitlines()
    check(log[0].startswith("timestamp,action,rule"), "CSV log has a header")
    check(sum(",LOG," in l for l in log) == 2, "2 LOG events (github.com, api.github.com)")
    check(sum(",BLOCK," in l for l in log) == 6, "6 BLOCK events")

    # Robustness: corrupt / unsupported inputs must fail cleanly.
    trunc = os.path.join(tmp, "trunc.pcap")
    with open(src, "rb") as f, open(trunc, "wb") as g:
        g.write(f.read()[:-7])
    r = run([trunc, os.path.join(tmp, "t.pcap"), "--quiet"])
    check(r.returncode == 1 and "truncated" in r.stderr, "truncated capture reported as an error")
    ng = os.path.join(tmp, "x.pcapng")
    with open(ng, "wb") as g:
        g.write(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
    r = run([ng, os.path.join(tmp, "n.pcap"), "--quiet"])
    check(r.returncode == 1 and "pcapng" in r.stderr, "pcapng input rejected with a clear message")
    r = run([src, os.path.join(tmp, "b.pcap"), "--block-app", "NotAnApp"])
    check(r.returncode == 1, "unknown application name rejected")

print(f"\n{'ALL TESTS PASSED' if failures == 0 else str(failures) + ' FAILURE(S)'}")
sys.exit(1 if failures else 0)
