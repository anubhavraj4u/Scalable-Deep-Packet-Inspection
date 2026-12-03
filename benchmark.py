#!/usr/bin/env python3
"""Throughput benchmark: single-threaded baseline vs. several thread layouts.

Usage:
  python3 benchmark.py [--engine build/dpi_engine] [--scale 5000] [--runs 3]

Generates a large capture (about 226 packets per --scale unit), runs the engine
in each configuration and prints the median throughput.
"""
import argparse
import os
import re
import statistics
import subprocess
import sys
import tempfile

ap = argparse.ArgumentParser()
ap.add_argument("--engine", default=os.path.join("build", "dpi_engine"))
ap.add_argument("--scale", type=int, default=5000)
ap.add_argument("--runs", type=int, default=3)
args = ap.parse_args()

here = os.path.dirname(os.path.abspath(__file__))
cores = os.cpu_count() or 1
configs = [("single-thread", ["--single-thread"]), ("1 LB x 1 FP", ["--lbs", "1", "--fps", "1"]),
           ("1 LB x 2 FP", ["--lbs", "1", "--fps", "2"]), ("2 LB x 2 FP", ["--lbs", "2", "--fps", "2"])]
if cores >= 8:
    configs.append(("2 LB x 4 FP", ["--lbs", "2", "--fps", "4"]))
if cores >= 12:
    configs.append(("4 LB x 3 FP", ["--lbs", "4", "--fps", "3"]))

with tempfile.TemporaryDirectory() as tmp:
    pcap = os.path.join(tmp, "bench.pcap")
    subprocess.run([sys.executable, os.path.join(here, "generate_test_pcap.py"), "-o", pcap, "--scale",
                    str(args.scale)], check=True)
    print(f"\nCPU cores: {cores}\n")
    print(f"{'Configuration':<16}{'Mpps':>8}{'Gbps':>8}")
    for name, extra in configs:
        mpps, gbps = [], []
        for _ in range(args.runs):
            out = subprocess.run([args.engine, pcap, os.path.join(tmp, "out.pcap"), "--block-app", "YouTube",
                                  "--block-domain", "tiktok.com"] + extra, capture_output=True, text=True,
                                 check=True).stdout
            mpps.append(float(re.search(r"Throughput:\s+([\d.]+) Mpps", out).group(1)))
            gbps.append(float(re.search(r"([\d.]+) Gbps", out).group(1)))
        print(f"{name:<16}{statistics.median(mpps):>8.2f}{statistics.median(gbps):>8.2f}")
