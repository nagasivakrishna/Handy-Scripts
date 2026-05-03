#!/usr/bin/env python3

import argparse
import subprocess
import os
import sys
import time
from tqdm import tqdm
import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed

# -------- CONFIG --------
MAX_WORKERS = 4
NMAP_FLAGS = ["-T4", "--max-retries", "3", "--defeat-rst-ratelimit"]
START_TIME = time.time()
# ------------------------


def sanitize(name: str) -> str:
    return name.replace("/", "_").replace(" ", "_")


def run_nmap(cmd, outfile):
    try:
        with open(outfile, "w") as f:
            subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, check=False)
    except Exception as e:
        tqdm.write(f"[!] Error running {' '.join(cmd)}: {e}")


def scan_target(target: str):
    safe = sanitize(target)
    temp_dir = f"{safe}_inprogress"
    final_dir = safe

    # Create in-progress directory
    os.makedirs(temp_dir, exist_ok=True)

    try:
        tqdm.write(f"\n[+] [{target}] Full port scan...")
        run_nmap(
            ["nmap", "-p-", target, *NMAP_FLAGS],
            f"{temp_dir}/allp_{safe}.txt"
        )

        tqdm.write(f"[+] [{target}] Service scan (top ports)...")
        run_nmap(
            ["nmap", "-sC", "-sV", target, *NMAP_FLAGS],
            f"{temp_dir}/svc_small_{safe}.txt"
        )

        tqdm.write(f"[+] [{target}] Full service scan...")
        run_nmap(
            ["nmap", "-sC", "-sV", "-p-", target, *NMAP_FLAGS],
            f"{temp_dir}/svc_allp_{safe}.txt"
        )

        # Rename ONLY after all scans finish
        if os.path.exists(final_dir):
            shutil.rmtree(final_dir)
        os.rename(temp_dir, final_dir)
        tqdm.write(f"[✓] Finished: {target}")

    except Exception as e:
        tqdm.write(f"[!] Error scanning {target}: {e}")
        # Keep _inprogress folder for debugging
        return target

    return target



def load_targets(args):
    targets = []

    if args.file:
        if not os.path.exists(args.file):
            print("[-] File not found")
            sys.exit(1)
        with open(args.file) as f:
            targets.extend([line.strip() for line in f if line.strip()])

    if args.targets:
        targets.extend(args.targets)

    if not targets:
        print("[-] No targets provided")
        sys.exit(1)

    return targets


def main():
    parser = argparse.ArgumentParser(description="Parallel Nmap Recon Tool")
    parser.add_argument("targets", nargs="*", help="Targets (IPs/domains)")
    parser.add_argument("-f", "--file", help="Targets file")
    parser.add_argument("-w", "--workers", type=int, default=MAX_WORKERS,
                        help="Parallel workers (default 4)")

    args = parser.parse_args()
    targets = load_targets(args)

    total = len(targets)

    tqdm.write(f"[+] Starting scans on {total} targets with {args.workers} workers")

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(scan_target, t): t for t in targets}

        with tqdm(total=total, desc="Scanning hosts", unit="host") as pbar:
            for future in as_completed(futures):
                target = futures[future]

                # propagate exceptions if any
                try:
                    future.result()
                except Exception as e:
                    tqdm.write(f"[!] {target} failed: {e}")

                pbar.update(1)

    elapsed = int(time.time() - START_TIME)
    tqdm.write(f"\nAll scans completed in {elapsed}s.")



if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        tqdm.write("\n[!] Interrupted by user")
        sys.exit(1)
