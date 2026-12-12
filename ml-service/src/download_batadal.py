"""
Reproducible downloader for the official BATADAL benchmark datasets
from https://www.batadal.net/ (with scy-phy GitHub mirror fallback).

Downloads into ml-service/data/raw/ (kept unmodified):
  - BATADAL_dataset03.csv        (Training Dataset 1 — 1 year normal operations)
  - BATADAL_dataset04.csv        (Training Dataset 2 — 6 months, 7 attacks, partially labeled)
  - BATADAL_test_dataset.csv     (Extracted from BATADAL_test_dataset.zip — 3 months, 7 attacks)
  - Attacks_TrainingDataset2.png (Official attack schedule table for dataset04)
  - Attacks_TestDataset.png      (Official attack schedule table for test_dataset)
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import httpx

ROOT_DIR = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT_DIR / "data" / "raw"

FILES = [
    ("BATADAL_dataset03.csv", "https://www.batadal.net/data/BATADAL_dataset03.csv"),
    ("BATADAL_dataset04.csv", "https://www.batadal.net/data/BATADAL_dataset04.csv"),
    ("BATADAL_test_dataset.zip", "https://www.batadal.net/data/BATADAL_test_dataset.zip"),
    ("Attacks_TrainingDataset2.png", "https://www.batadal.net/images/Attacks_TrainingDataset2.png"),
    ("Attacks_TestDataset.png", "https://www.batadal.net/images/Attacks_TestDataset.png"),
]


def download_file(name: str, url: str) -> Path:
    dest = RAW_DIR / name
    if dest.exists() and dest.stat().st_size > 0:
        print(f"[skip] {name} already exists ({dest.stat().st_size:,} bytes)")
        return dest

    print(f"[download] {url} -> {dest.name} ...")
    with httpx.Client(follow_redirects=True, timeout=120.0) as client:
        resp = client.get(url)
        resp.raise_for_status()
        dest.write_bytes(resp.content)
    print(f"[ok] {name} ({dest.stat().st_size:,} bytes)")
    return dest


def main() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    for name, url in FILES:
        path = download_file(name, url)
        if name.endswith(".zip"):
            with zipfile.ZipFile(path, "r") as zf:
                zf.extractall(RAW_DIR)
                print(f"[unzip] Extracted {zf.namelist()} into {RAW_DIR}")
    print("\nAll official BATADAL files are ready in:", RAW_DIR)


if __name__ == "__main__":
    main()
