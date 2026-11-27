
import csv
import sys
import statistics
from pathlib import Path
from collections import defaultdict


CSV_HEADER = [
    "part",
    "algorithm",
    "operation",
    "message_bytes",
    "run",
    "nanoseconds"
]

SUMMARY_HEADER = [
    "part",
    "algorithm",
    "operation",
    "message_bytes",
    "samples",
    "median_ns",
    "iqr_ns",
    "median_ms",
    "iqr_ms"
]


def analyse_results(input_file, output_file):

    groups = defaultdict(list)
    run_numbers = defaultdict(set)

    # Read the raw benchmark data
    with open(input_file, newline="") as file:
        reader = csv.DictReader(file)

        if reader.fieldnames != CSV_HEADER:
            raise ValueError("Unexpected CSV header")

        for row in reader:
            part = row["part"]
            algorithm = row["algorithm"]
            operation = row["operation"]
            message_bytes = int(row["message_bytes"])
            run = int(row["run"])
            nanoseconds = int(row["nanoseconds"])

            if nanoseconds < 0:
                raise ValueError("Negative execution time found")

            key = (
                part,
                algorithm,
                operation,
                message_bytes
            )

            if run in run_numbers[key]:
                raise ValueError(
                    f"Duplicate run {run} for {key}"
                )

            run_numbers[key].add(run)

            # Run 0 is a warm-up
            if run == 0:
                continue

            groups[key].append(nanoseconds)

    summary = []

    for key in sorted(groups):
        part, algorithm, operation, message_bytes = key
        times = groups[key]

        # RSA key generation uses 21 total runs
        if algorithm.startswith("RSA-") and operation == "keygen":
            expected_runs = 21
        else:
            expected_runs = 101

        expected_set = set(range(expected_runs))

        if run_numbers[key] != expected_set:
            raise ValueError(
                f"Missing or unexpected runs for {key}"
            )

        median = statistics.median(times)

        quartiles = statistics.quantiles(times, n=4)
        iqr = quartiles[2] - quartiles[0]

        summary.append([
            part,
            algorithm,
            operation,
            message_bytes,
            len(times),
            median,
            iqr,
            median / 1_000_000,
            iqr / 1_000_000
        ])

    # Save the summary
    output_file.parent.mkdir(parents=True, exist_ok=True)

    with open(output_file, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(SUMMARY_HEADER)
        writer.writerows(summary)

    print(f"\nAnalysed {len(summary)} benchmark groups")
    print(f"Summary saved to: {output_file}")

    print("\nBenchmark summary (milliseconds)")
    print("-" * 90)

    for row in summary:
        (
            part, algorithm, operation, message_bytes,
            samples, median_ns, iqr_ns,
            median_ms, iqr_ms
        ) = row

        print(
            f"{algorithm:22} "
            f"{operation:12} "
            f"{message_bytes:8} bytes "
            f"Median: {median_ms:12.6f} ms "
            f"IQR: {iqr_ms:12.6f} ms"
        )


def main():

    if len(sys.argv) != 2:
        print("Usage: python analyse_results.py results/run-1")
        sys.exit(1)

    directory = Path(sys.argv[1])

    input_file = directory / "raw.csv"
    output_file = directory / "summary.csv"

    if not input_file.exists():
        print(f"File not found: {input_file}")
        sys.exit(1)

    analyse_results(input_file, output_file)


if __name__ == "__main__":
    main()
