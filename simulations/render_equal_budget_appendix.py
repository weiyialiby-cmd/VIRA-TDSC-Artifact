"""Render the bilingual D.4 tables from the two-stage paired replay summaries."""
import argparse
import csv
import math
from pathlib import Path


STAGES = ("A", "B")
PROFILES = (("step", "S"), ("ramp", "G"))
COUNTS = (33, 50, 67)
POLICIES = (("hold", "Hold"), ("history", "History"), ("window", "Window"))


def read_indexed_csv(path, keys):
    """Index rows by the design fields and reject duplicate cells."""
    with path.open(encoding="utf-8", newline="") as stream:
        result = {}
        for row in csv.DictReader(stream):
            key = tuple(row[name] for name in keys)
            if key in result:
                raise ValueError(f"Duplicate design {key} in {path}")
            result[key] = row
    return result


def format_milliunits(value):
    """Round large differences to whole milliunits and keep the sign near zero."""
    scaled = 1000 * value
    if abs(scaled) >= 10:
        return f"{scaled:.0f}"
    if scaled == 0:
        return "0"
    if abs(scaled) < 0.01:
        coefficient, exponent = f"{scaled:.1e}".split("e")
        return rf"{coefficient}\!\times\!10^{{{int(exponent)}}}"
    return f"{scaled:.2f}".rstrip("0").rstrip(".")


def render_contrast_rows(contrasts, phase):
    """Show differences, six-condition simultaneous intervals and strict win counts."""
    rows = []
    for stage in STAGES:
        for policy, label in POLICIES:
            cells = [stage, label]
            for count in COUNTS:
                for profile, _ in PROFILES:
                    row = contrasts[stage, profile, str(count), phase, policy]
                    mean, lower, upper = (float(row[key]) for key in (
                        "beta_minus_method", "bonferroni_lower", "bonferroni_upper"))
                    wins, ties, losses = (int(row[key]) for key in ("wins", "ties", "losses"))
                    if (min(wins, ties, losses) < 0 or wins + ties + losses != 32 or
                            int(row["n"]) != 32 or not lower <= mean <= upper):
                        raise ValueError(f"Invalid paired result: {row}")
                    cells.append(rf"${format_milliunits(mean)}\,[{format_milliunits(lower)},"
                                 rf"{format_milliunits(upper)}]^{{{wins}}}$")
            rows.append(" & ".join(cells) + r"\\")
    return rows


def render_diagnostic_rows(diagnostics):
    """Print mean early and late MAE, their difference, and pre-audit weight shares."""
    rows = []
    for stage in STAGES:
        for count in COUNTS:
            for profile, code in PROFILES:
                pair = [diagnostics[stage, profile, str(count), method]
                        for method in ("beta_rate", "history")]
                cells = [stage, f"{count} {code}"]
                for row in pair:
                    early, late, change = (float(row[key]) for key in (
                        "early_drift_mae", "late_drift_mae", "early_minus_late"))
                    if (min(early, late) < 0 or not math.isclose(early - late, change,
                                                                 rel_tol=0, abs_tol=1e-9)):
                        raise ValueError(f"Inconsistent window means: {row}")
                    if not 0 <= float(row["unshifted_weight_share_319"]) <= 1:
                        raise ValueError(f"Invalid weight share: {row}")
                for key in ("early_drift_mae", "late_drift_mae", "early_minus_late"):
                    cells.extend(f"{float(row[key]):.3f}" for row in pair)
                cells.extend(f"{100*float(row['unshifted_weight_share_319']):.2f}" for row in pair)
                rows.append(" & ".join(cells) + r"\\")
    return rows


def main():
    """Read replay summaries and write the numerical table rows used by both appendices."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).resolve().parent,
                        help="directory containing the replay CSVs and receiving the LaTeX rows")
    directory = parser.parse_args().directory
    design = ("stage", "profile", "shifted")
    contrasts = read_indexed_csv(directory / "equal_budget_contrasts.csv",
                                 (*design, "phase", "method"))
    diagnostics = read_indexed_csv(directory / "equal_budget_diagnostics.csv",
                                   (*design, "method"))
    tables = {phase: render_contrast_rows(contrasts, phase) for phase in ("drift", "recovery")}
    tables["response"] = render_diagnostic_rows(diagnostics)
    for name, rows in tables.items():
        (directory / f"equal_budget_{name}_rows.tex").write_text("\n".join(rows) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
