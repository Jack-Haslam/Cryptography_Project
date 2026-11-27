
import csv
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np


INPUT_FILE = Path("results/comparison.csv")
OUTPUT_DIR = Path("results/graphs")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def load_results():
    with open(INPUT_FILE, newline="") as file:
        return list(csv.DictReader(file))


def get_median(row, device):
    return float(row[f"{device}_median_ms"])


def get_iqr(row, device):
    return float(row[f"{device}_iqr_ms"])


def save_graph(filename):
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / filename, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"Created: {OUTPUT_DIR / filename}")


def plot_operation(rows, part, operation, filename):
    selected = [
        row for row in rows
        if row["part"].lower() == part
        and row["operation"] == operation
    ]

    if not selected:
        print(f"No data found for {part}: {operation}")
        return

    selected.sort(key=lambda row: row["algorithm"])

    labels = [row["algorithm"] for row in selected]
    mac = [get_median(row, "mac") for row in selected]
    windows = [get_median(row, "windows") for row in selected]

    mac_iqr = [get_iqr(row, "mac") for row in selected]
    windows_iqr = [get_iqr(row, "windows") for row in selected]

    x = np.arange(len(labels))
    width = 0.36

    fig, ax = plt.subplots(figsize=(12, 6))

    ax.bar(
        x - width / 2, mac, width,
        label="Mac", yerr=np.array(mac_iqr) / 2,
        capsize=3
    )

    ax.bar(
        x + width / 2, windows, width,
        label="Windows", yerr=np.array(windows_iqr) / 2,
        capsize=3
    )

    ax.set_title(f"{part.title()} — {operation.title()}")
    ax.set_ylabel("Median execution time (ms)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=40, ha="right")
    ax.legend()
    ax.grid(axis="y", alpha=0.25)

    save_graph(filename)


def plot_aead(rows, operation):
    selected = [
        row for row in rows
        if row["operation"] == operation
        and row["algorithm"] in [
            "AES-128-GCM",
            "AES-256-GCM",
            "ChaCha20-Poly1305",
            "AES-256-GCM-SIV"
        ]
    ]

    if not selected:
        print(f"No AEAD data found for {operation}")
        return

    algorithms = sorted(set(row["algorithm"] for row in selected))
    devices = ["mac", "windows"]

    fig, ax = plt.subplots(figsize=(11, 6))

    for algorithm in algorithms:
        algorithm_rows = sorted(
            [row for row in selected if row["algorithm"] == algorithm],
            key=lambda row: int(row["message_bytes"])
        )

        sizes = [
            int(row["message_bytes"])
            for row in algorithm_rows
        ]

        for device in devices:
            times = [
                get_median(row, device)
                for row in algorithm_rows
            ]

            ax.plot(
                sizes,
                times,
                marker="o",
                label=f"{algorithm} ({device.title()})",
                linestyle="-" if device == "mac" else "--"
            )

    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xticks([64, 1024, 16384, 1048576])
    ax.set_xticklabels(["64 B", "1 KiB", "16 KiB", "1 MiB"])

    ax.set_title(f"Authenticated Encryption — {operation.title()}")
    ax.set_xlabel("Message size")
    ax.set_ylabel("Median execution time (ms)")
    ax.legend(fontsize=8)
    ax.grid(alpha=0.3, which="both")

    save_graph(f"aead_{operation}.png")


def plot_ratios(rows):
    selected = [
        row for row in rows
        if row["operation"] in ["encapsulate", "sign"]
    ]

    selected.sort(key=lambda row: (
        row["operation"], row["algorithm"]
    ))

    labels = [
        f"{row['algorithm']} ({row['operation']})"
        for row in selected
    ]

    ratios = [
        float(row["windows_to_mac_ratio"])
        for row in selected
    ]

    fig, ax = plt.subplots(figsize=(12, 8))

    ax.barh(labels, ratios)
    ax.axvline(1.0, color="black", linestyle="--")

    ax.set_xlabel("Windows median / Mac median")
    ax.set_title("Device Performance Ratios")
    ax.invert_yaxis()
    ax.grid(axis="x", alpha=0.25)

    save_graph("performance_ratios.png")


def main():
    if not INPUT_FILE.exists():
        print(f"Missing file: {INPUT_FILE}")
        return

    rows = load_results()

    print(f"Loaded {len(rows)} comparison rows")

    for operation in ["keygen", "encapsulate", "decapsulate"]:
        plot_operation(
            rows, "kem", operation,
            f"kem_{operation}.png"
        )

    for operation in ["keygen", "sign", "verify"]:
        plot_operation(
            rows, "signature", operation,
            f"signature_{operation}.png"
        )

    for operation in ["encrypt", "decrypt"]:
        plot_aead(rows, operation)

    plot_ratios(rows)

    print("\nGraph generation complete!")


if __name__ == "__main__":
    main()
