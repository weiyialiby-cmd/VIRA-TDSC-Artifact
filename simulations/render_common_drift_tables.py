"""Write the numerical rows of the paper's 100-worker tables from the trace summary."""
import argparse
import itertools
import json
import math
from pathlib import Path


HERE = Path(__file__).resolve().parent
METHODS = ("equal", "median", "rptd", "hold", "history", "window")
METHOD_LABELS = ("Equal", "Median", "RPTD", "Hold", "History", "Window")
TABLE_METHODS = ("equal", "median", "rptd", "beta_rate", "hold", "history", "window")
DESIGNS = [("control", 0)] + [(shape, n) for n in (33, 50, 67) for shape in ("step", "ramp")]


def interval_cell(phase_result, first, second):
    """Check contrast direction and print both endpoints in thousandths of a report unit."""
    contrasts = phase_result["paired_mae"]
    if f"{first}-{second}" in contrasts:
        interval = contrasts[f"{first}-{second}"]
        lower, mean, upper = interval["lower"], interval["mean"], interval["upper"]
    else:
        interval = contrasts[f"{second}-{first}"]
        lower, mean, upper = -interval["upper"], -interval["mean"], -interval["lower"]
    difference = phase_result["mae"][first] - phase_result["mae"][second]
    if not lower <= mean <= upper or not math.isclose(mean, difference, rel_tol=0, abs_tol=1e-12):
        raise ValueError(f"Inconsistent paired interval for {first} minus {second}: {interval}")
    # Keep the sign of nonzero endpoints that would round to zero on the milli-unit grid.
    endpoints = []
    for bound in (lower, upper):
        milliunits = 1000 * bound
        if 0 < abs(milliunits) < 0.5:
            endpoints.append(f"{milliunits:.2g}")
        else:
            endpoints.append(f"{milliunits:.0f}")
    return "$[" + ",".join(endpoints) + "]$"


def render_rows(summary, output, equal_budget_summary):
    """Merge native Beta-Rate into Table 5; render the original contrasts and detection counts separately."""
    conditions = {(row["profile"], row["shifted"]): row for row in summary["conditions"]}
    budget_conditions = {(row["profile"], row["shifted"]): row for row in equal_budget_summary["conditions"]}
    if (equal_budget_summary["worlds"] != 32 or len(equal_budget_summary["conditions"]) != len(DESIGNS)
            or set(budget_conditions) != set(DESIGNS)):
        raise ValueError("The native Beta-Rate results must contain 32 repetitions of all seven conditions.")
    if len(summary["conditions"]) != len(DESIGNS) or set(conditions) != set(DESIGNS):
        raise ValueError("The paper requires one control and both onset profiles at each group size.")
    if summary["worlds"] != 32 or summary["phase_bounds"] != {
        "warmup": [0, 128], "drift": [128, 320], "recovery": [320, 512],
    }:
        raise ValueError("The manuscript requires 32 paired repetitions with the published phase boundaries.")
    for phase in ("drift", "recovery"):
        rows = []
        for shape, count in DESIGNS:
            condition = conditions[shape, count]
            result = condition["phases"][phase]
            if result["planned"] != 32 * 192 or result["common"] != result["planned"]:
                raise ValueError("The printed common-support statement no longer matches the trace.")
            if any(result["published"][key] != result["planned"] for key in METHODS):
                raise ValueError("Update the publication rates in the manuscript.")
            design = str(count) + {"control": "", "step": " S", "ramp": " G"}[shape]
            native = budget_conditions[shape, count]["stages"]["B"]["mae"][phase]
            for method in ("hold", "history", "window"):
                if not math.isclose(native[method], result["mae"][method], rel_tol=0, abs_tol=1e-12):
                    raise ValueError(f"Native {method} replay differs from Table 5 at {shape}, {count}, {phase}.")
            maes = {**result["mae"], "beta_rate": native["beta_rate"]}
            if not math.isfinite(maes["beta_rate"]) or maes["beta_rate"] < 0:
                raise ValueError(f"Invalid native Beta-Rate MAE at {shape}, {count}, {phase}.")
            lowest_mae = min(maes[method] for method in TABLE_METHODS)
            cells = [design]
            for method in TABLE_METHODS:
                mae = maes[method]
                printed_mae = f"{mae:.3f}"
                cells.append(r"\textbf{" + printed_mae + "}" if mae == lowest_mae else printed_mae)
            rows.append(" & ".join(cells) + r"\\")
        (output / f"common_drift_{phase}_rows.tex").write_text("\n".join(rows) + "\n", encoding="utf-8")
        interval_rows = []
        for i, j in itertools.combinations(range(len(METHODS)), 2):
            cells = [METHOD_LABELS[i] + "$-$" + METHOD_LABELS[j]]
            for design in DESIGNS:
                cells.append(interval_cell(conditions[design]["phases"][phase], METHODS[i], METHODS[j]))
            interval_rows.append(" & ".join(cells) + r"\\")
        (output / f"common_drift_{phase}_intervals.tex").write_text(
            "\n".join(interval_rows) + "\n", encoding="utf-8")
    detection_rows = []
    for shape, count in DESIGNS:
        condition = conditions[shape,count]
        design = str(count) + {"control":"", "step":" S", "ramp":" G"}[shape]
        wait = condition["median_observed_wait"]
        missed = condition["undetected"]
        if len(condition["waits_by_world"]) != 32 or (count > 0 and
                missed != sum(t is None for t in condition["waits_by_world"])):
            raise ValueError("Incomplete detection evidence")
        cells = [design, "---" if wait is None else f"{wait:g}", "---" if missed is None else str(missed)]
        for phase in ("drift","recovery"):
            result = condition["phases"][phase]
            cells.append(f"{result['healthy_now_failed']}/{result['healthy_now_audited']}")
        detection_rows.append(" & ".join(cells) + r"\\")
    (output / "common_drift_detection_rows.tex").write_text(
        "\n".join(detection_rows) + "\n", encoding="utf-8")


def main():
    """Load both matched replay summaries and refresh the table inputs beside this script."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", type=Path, default=HERE / "common_drift_summary.json")
    parser.add_argument("--equal-budget-summary", type=Path, default=HERE / "equal_budget_summary.json")
    parser.add_argument("--output-dir", type=Path, default=HERE)
    arguments = parser.parse_args()
    arguments.output_dir.mkdir(parents=True, exist_ok=True)
    render_rows(json.loads(arguments.summary.read_text(encoding="utf-8")), arguments.output_dir,
                json.loads(arguments.equal_budget_summary.read_text(encoding="utf-8")))


if __name__ == "__main__":
    main()
