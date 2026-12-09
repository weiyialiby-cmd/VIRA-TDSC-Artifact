"""Check release integrity and scan publishable files without printing matched values.

Run from any working directory with Python 3.12. The check scans text,
decompresses bundled archives, rejects unsafe archive members, and checks the
SHA-256 manifest. No network service receives file contents. Regenerate the
manifest with --write-manifest after intentionally updating the release.
"""

import argparse
from collections import Counter
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import sys
import zipfile


ROOT = Path(__file__).resolve().parent
MANIFEST = "MANIFEST.sha256"
MANIFEST_NAMES = (MANIFEST, "SHA256SUMS")
MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 4
MAX_ARCHIVE_MEMBERS = 2500
LOCAL_ROOTS = {".git", ".venv", "local-data", "outputs", "runs"}
TEXT_SUFFIXES = {".py", ".md", ".txt", ".tex", ".csv", ".tsv", ".json", ".jsonl", ".sha256",
                 ".toml", ".yaml", ".yml", ".cff", ".cfg", ".ini"}
TEXT_FILENAMES = {".gitignore", ".gitattributes", "LICENSE", "SHA256SUMS", "SESSION_SHA256SUMS"}
EXCLUDED_NAME = re.compile(
    r"(?:^|[._-])(?:__pycache__|pycache|\.pytest_cache|draft|scratch|review_report|peer_review|"
    r"reviewer_report|pre_review|notes|secrets?)(?:$|[._-])|审稿|评审|草稿|复审|审查报告",
    re.I,
)
CHECKS = {
    "local Windows path": re.compile(r"(?i)(?<![\w/])\b[a-z]:[\\/](?![\\/]|\s)[^\s\"'<>]"),
    "local POSIX path": re.compile(r"(?<![/\w:])/(?:home|root|Users|mnt/[a-z]|private/var|opt/conda|usr/local)/[^\s\"'<>]"),
    "private-key material": re.compile(r"-{5}BEGIN (?:[A-Z]+ )*PRIVATE KEY-{5}"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    "service credential": re.compile(r"\b(?:AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{35}|"
                                     r"xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b"),
    "embedded HTTP credential": re.compile(r"https?://[^\s/@]+:[^\s/@]+@", re.I),
    "bearer token": re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_.~+/=-]{20,}"),
    "literal secret assignment": re.compile(
        r"""(?ix)\b(?:access_token|refresh_token|api_key|secret_key|private_key|password|github_token)
            ["']?\s*[:=]\s*["'][^"'\r\n]{16,}["']"""
    ),
}


def bounded_bytes(stream):
    """Read one bounded payload or fail instead of accepting an unchecked large file."""
    payload = stream.read(MAX_FILE_BYTES + 1)
    if len(payload) > MAX_FILE_BYTES:
        raise ValueError("file or archive member exceeds the scan limit")
    return payload


def check_json_secrets(text):
    """Detect nonempty serialized private credentials in JSON and JSONL-style data."""
    parsed = json.loads(text)
    pending = [parsed]
    fields = {"private_key", "secret_key", "access_token", "refresh_token", "api_key",
              "password", "github_token", "paillier_private_key"}
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            for key, field in value.items():
                if key.lower().replace("-", "_") in fields and field not in (None, "", [], {}):
                    return True
                if isinstance(field, (dict, list)):
                    pending.append(field)
        elif isinstance(value, list):
            pending.extend(field for field in value if isinstance(field, (dict, list)))
    return False


def scan_payload(path, payload, depth, counts, issues):
    """Inspect a text file or recurse through an archive without filesystem extraction."""
    if depth > MAX_ARCHIVE_DEPTH:
        issues.append((str(path), "archive nesting exceeds the scan limit"))
        return
    if any(EXCLUDED_NAME.search(name) for name in path.parts) or path.name.lower().startswith(".env"):
        issues.append((str(path), "excluded file or directory name"))
        return
    suffix = path.suffix.lower()
    if suffix == ".zip":
        counts["archives"] += 1
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            members = archive.infolist()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise ValueError("ZIP member count exceeds the scan limit")
            seen = set()
            for member in members:
                member_name = PurePosixPath(member.filename)
                if (member_name.is_absolute() or "\\" in member.filename or ".." in member_name.parts
                        or re.match(r"^[A-Za-z]:", member.filename) or member_name in seen
                        or ((member.external_attr >> 16) & 0o170000) == 0o120000
                        or member.flag_bits & 1):
                    issues.append((str(path), "unsafe, duplicate or encrypted ZIP member"))
                    continue
                seen.add(member_name)
                if member.is_dir():
                    continue
                counts["archive_members"] += 1
                with archive.open(member) as stream:
                    scan_payload(path / member_name, bounded_bytes(stream), depth + 1, counts, issues)
    elif suffix == ".gz":
        counts["archives"] += 1
        counts["archive_members"] += 1
        with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
            scan_payload(path.with_suffix(""), bounded_bytes(stream), depth + 1, counts, issues)
    elif suffix in TEXT_SUFFIXES or path.name in TEXT_FILENAMES:
        counts["text_files_and_members"] += 1
        text = payload.decode("utf-8-sig")
        for name, rule in CHECKS.items():
            matching = rule.search(text)
            if matching:
                issues.append((str(path), f"{name}, line {text.count(chr(10), 0, matching.start()) + 1}"))
        if suffix == ".json" and check_json_secrets(text):
            issues.append((str(path), "serialized private credential field"))
        if suffix == ".jsonl" and any(check_json_secrets(line) for line in text.splitlines() if line.strip()):
            issues.append((str(path), "serialized private credential field"))
    else:
        issues.append((str(path), "opaque or unexpected file format"))


def scan_release():
    """Return file digests, scan counts and issue locations for publishable files."""
    hashes, issues = {}, []
    counts = Counter()
    for file in sorted(ROOT.rglob("*")):
        relative = PurePosixPath(file.relative_to(ROOT).as_posix())
        if relative.parts[0] in LOCAL_ROOTS or str(relative) in MANIFEST_NAMES:
            continue
        if file.is_symlink():
            issues.append((str(relative), "symbolic link"))
            continue
        if file.is_dir():
            if any(EXCLUDED_NAME.search(part) for part in relative.parts):
                issues.append((str(relative), "excluded directory name"))
            continue
        counts["release_files"] += 1
        try:
            with file.open("rb") as stream:
                payload = bounded_bytes(stream)
            hashes[str(relative)] = hashlib.sha256(payload).hexdigest()
            scan_payload(relative, payload, 0, counts, issues)
        except (UnicodeError, OSError, ValueError, EOFError, zipfile.BadZipFile, RuntimeError) as error:
            issues.append((str(relative), f"inspection failed ({type(error).__name__})"))
    return hashes, counts, issues


def main():
    """Verify the scan and checksum manifest, or write a fresh manifest after a clean scan."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-manifest", action="store_true")
    args = parser.parse_args()
    hashes, counts, issues = scan_release()
    expected = "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items()))
    for name in MANIFEST_NAMES:
        path = ROOT / name
        if args.write_manifest and not issues:
            path.write_text(expected, encoding="utf-8", newline="\n")
        elif not path.is_file() or path.read_text(encoding="utf-8") != expected:
            issues.append((name, "missing or different release manifest"))
    print(json.dumps({"counts": dict(counts), "issues": issues, "passed": not issues}, indent=2))
    return int(bool(issues))


if __name__ == "__main__":
    sys.exit(main())
