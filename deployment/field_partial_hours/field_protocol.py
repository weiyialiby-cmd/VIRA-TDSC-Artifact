"""Shared paths, frozen field settings and atomic archive writers for the partial-hour experiment."""

from contextlib import contextmanager
import csv
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile


HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
RESULTS = HERE / "results"
PAPER = HERE / "paper"
CONTROL_RESULTS = HERE.parent / "results"
ARTIFACT = Path(os.environ.get("VIRA_FIELD_DEPLOYMENT", HERE / "frozen_deployment"))
sys.path.insert(0, str(ARTIFACT))

SITES = {
    "senseurcity": ("SensEURCity", 336, 672, 36.75, 6),
    "cairsense": ("CAIRSENSE", 0, 3024, 17.10, 6),
    "epa_nc": ("EPA NC", 336, 2016, 6.36, 3),
}
METHODS = ("Equal", "BinaryHold", "GradedHold", "History", "Beta11", "BetaHalf", "RPTD")
CONTROL_METHODS = ("Equal", "BinaryHold", "GradedHold", "RPTD")
BINARY_METHODS = ("BinaryHold", "History", "Beta11", "BetaHalf")
PROTOTYPE_INTERVAL = (0, 10000)


def require(condition, message):
    """Raise on a broken data or protocol invariant, also under optimized Python."""
    if not condition:
        raise ValueError(message)


def digest_file(path):
    """Return the SHA-256 of exact file bytes using bounded memory."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@contextmanager
def archive_text(path):
    """Atomically replace one experiment-local UTF-8 artifact after its writer succeeds."""
    path = path.resolve()
    require(HERE in path.parents, f"Output outside experiment: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, suffix=".partial", delete=False) as temp:
        partial = Path(temp.name)
    try:
        with partial.open("wb") as raw:
            binary = gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=3) if path.suffix == ".gz" else raw
            with io.TextIOWrapper(binary, encoding="utf-8", newline="") as stream:
                yield stream
        os.replace(partial, path)
    finally:
        partial.unlink(missing_ok=True)


def write_rows(path, records):
    """Write a nonempty sequence of records with explicit columns and blank missing values."""
    with archive_text(path) as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)


def write_json(path, document):
    """Save a finite JSON document in the experiment directory."""
    with archive_text(path) as stream:
        json.dump(document, stream, indent=2, ensure_ascii=False, allow_nan=False)
        stream.write("\n")


def load_hours(site):
    """Read exact means, minute masks and calendar labels for one site from the new archive."""
    with gzip.open(DATA / f"{site}_hours.jsonl.gz", "rt", encoding="utf-8") as stream:
        return [json.loads(line) for line in stream]


def archived_seeds(site):
    """Read the 32 original Table 4 seeds, using their checksum-verified export in an extracted package."""
    original = CONTROL_RESULTS / "deployment_range_seed_metrics.json"
    if original.exists():
        records = json.loads(original.read_bytes())["sites"][site]["seeds"]
        indexed_seeds = [(r["index"], r["seed"]) for r in records]
    else:
        export = DATA / "seeds.csv"
        evidence = json.loads((RESULTS/"reproduction.json").read_bytes())
        require(digest_file(export)==evidence["first_run_sha256"]["data/seeds.csv"], "Exported Table 4 seeds changed")
        with export.open(encoding="utf-8", newline="") as stream:
            indexed_seeds = [(int(r["seed_index"]), r["seed"]) for r in csv.DictReader(stream) if r["site"]==site]
    seeds = [seed for _, seed in indexed_seeds]
    require([index for index, _ in indexed_seeds] == list(range(32)) and len(set(seeds)) == 32,
            f"Invalid seed archive for {site}")
    return seeds
