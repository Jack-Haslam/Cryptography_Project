
import csv
from pathlib import Path


def load_summary(filename):
    results = {}

    with open(filename, newline="") as file:
        reader = csv.DictReader(file)

        required = {
            "part", "algorithm", "operation",
            "message_bytes", "median_ns", "iqr_ns"
        }

        if not required.issubset(reader.fieldnames or []):
            raise ValueError(f"Missing columns in {filename}")

        for row in reader:
            key = (
                row["part"],
                row["algorithm"],
                row["operation"],
                int(row["message_bytes"])
            )

            if key in results:
                raise ValueError(f"Duplicate benchmark: {key}")

            results[key] = {
                "median_ns": float(row["median_ns"]),
                "iqr_ns": float(row["iqr_ns"])
            }

    return results


def compare_results():

    mac_file = Path("results/run-1/summary.csv")
    windows_file = Path("results/run-2/summary.csv")
    output_file = Path("results/comparison.csv")

    mac = load_summary(mac_file)
    windows = load_summary(windows_file)

    mac_keys = set(mac)
    windows_keys = set(windows)

    if mac_keys != windows_keys:
        raise ValueError(
            "The devices have different benchmark groups.\n"
            f"Missing from Windows: {sorted(mac_keys - windows_keys)}\n"
            f"Missing from Mac: {sorted(windows_keys - mac_keys)}"
        )

    if len(mac_keys) != 83:
        raise ValueError(
            f"Expected 83 benchmark groups, found {len(mac_keys)}"
        )

    output_file.parent.mkdir(parents=True, exist_ok=True)

    header = [
        "part",
        "algorithm",
        "operation",
        "message_bytes",
        "mac_median_ms",
        "windows_median_ms",
        "mac_iqr_ms",
        "windows_iqr_ms",
        "windows_to_mac_ratio",
        "faster_device",
        "percentage_difference"
    ]

    comparison_rows = []

    for key in sorted(mac_keys):
        part, algorithm, operation, message_bytes = key

        mac_median = mac[key]["median_ns"] / 1_000_000
        windows_median = windows[key]["median_ns"] / 1_000_000

        mac_iqr = mac[key]["iqr_ns"] / 1_000_000
        windows_iqr = windows[key]["iqr_ns"] / 1_000_000

        if mac_median <= 0:
            raise ValueError(f"Invalid Mac median for {key}")

        ratio = windows_median / mac_median

        percentage = (
            (windows_median - mac_median) / mac_median
        ) * 100

        if mac_median < windows_median:
            faster = "Mac"
        elif windows_median < mac_median:
            faster = "Windows"
        else:
            faster = "Equal"

        comparison_rows.append([
            part,
            algorithm,
            operation,
            message_bytes,
            round(mac_median, 6),
            round(windows_median, 6),
            round(mac_iqr, 6),
            round(windows_iqr, 6),
            round(ratio, 4),
            faster,
            round(percentage, 2)
        ])

    with open(output_file, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(comparison_rows)

    print(f"Compared {len(comparison_rows)} benchmark groups")
    print(f"Comparison saved to: {output_file}")

    mac_faster = sum(
        row[9] == "Mac" for row in comparison_rows
    )
    windows_faster = sum(
        row[9] == "Windows" for row in comparison_rows
    )
    equal = sum(
        row[9] == "Equal" for row in comparison_rows
    )

    print(f"\nMac faster: {mac_faster} groups")
    print(f"Windows faster: {windows_faster} groups")
    print(f"Equal: {equal} groups")


if __name__ == "__main__":
    compare_results()
