"""Optional figure generator. Install matplotlib before running this module."""
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.ticker import FuncFormatter

DIRECTORY = Path(__file__).resolve().parent


def main():
    with (DIRECTORY / "results.csv").open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    by_mode = {
        mode: {int(row["degree"]): row for row in rows if row["mode"] == mode and row["status"] == "PASS"}
        for mode in ("daily", "packed")
    }
    colors = {"daily": "#227159", "packed": "#8057ab"}
    figure, axes = plt.subplots(1, 2, figsize=(10.4, 4.8), layout="constrained")
    for ax, field, title, divisor in (
        (axes[0], "cloud_sum_ms", "Weekly aggregation latency", 1),
        (axes[1], "public_context_bytes", "Public-context transfer", 1024 ** 2),
    ):
        for mode, data in by_mode.items():
            x = sorted(data)
            values = [float(data[degree][field]) / divisor for degree in x]
            ax.plot(x, values, "o-", color=colors[mode], label=mode.capitalize(), linewidth=2.4)
            for degree, value in zip(x, values):
                offset = 8 if mode == "packed" else -14
                ax.annotate(f"{value:.2f}", (degree, value), textcoords="offset points",
                            xytext=(0, offset), ha="center", color=colors[mode], fontsize=9)
        ax.set_yscale("log")
        ax.set_ylim(ax.get_ylim()[0] / 1.4, ax.get_ylim()[1] * 1.6)
        ax.set_title(title, loc="left", fontweight="bold", pad=12)
        ax.set_xlabel("Polynomial modulus degree")
        ax.set_ylabel("Milliseconds (log scale)" if divisor == 1 else "MiB (log scale)")
        ax.set_xticks([4096, 8192, 16384], labels=["4,096", "8,192", "16,384"])
        ax.set_xscale("log", base=2)
        ax.set_xlim(3400, 20000)
        ax.grid(axis="y", which="major", alpha=.22)
        ax.yaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}"))
        ax.spines[["top", "right"]].set_visible(False)
    axes[0].legend(loc="upper left", frameon=False)
    figure.suptitle("BFV daily vs packed · TenSEAL 0.3.16", fontsize=15, fontweight="bold")
    figure.savefig(DIRECTORY / "benchmark_comparison.png", dpi=190)


if __name__ == "__main__":
    main()
