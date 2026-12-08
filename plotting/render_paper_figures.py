"""Regenerate the English manuscript figures and supported TeX rows from archived results."""

import argparse
from pathlib import Path
import subprocess
import sys

SCRIPTS = (
    "plot_protocol_and_robustness.py",
    "plot_audit_budget_response.py",
    "plot_common_drift.py",
    "plot_prototype_costs.py",
)


def main():
    """Run the existing figure renderers with a shared output directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("outputs/figures"))
    options = parser.parse_args()
    source_dir = Path(__file__).resolve().parent
    for script in SCRIPTS:
        subprocess.run(
            [sys.executable, "-B", str(source_dir / script), "--output-dir", str(options.output_dir)],
            check=True,
        )


if __name__ == "__main__":
    main()
