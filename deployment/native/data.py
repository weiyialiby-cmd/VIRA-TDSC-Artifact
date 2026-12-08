"""Read and verify external source and prepared-input identities for the frozen replay."""

import hashlib
import json
from pathlib import Path


def read_json(path):
    """Read a UTF-8 JSON document without modifying it."""
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


HERE = Path(__file__).resolve().parent
MANIFEST = read_json(HERE.parent / 'input_manifest.json')
CONFIG = read_json(HERE / 'real_timeseries_config.json')


def canonical_sha256(value):
    """Hash a prepared JSON value independently of file layout or line endings."""
    canonical = json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def verify_prepared_value(relative_path, value):
    """Reject any prepared table that differs from the archived replay input."""
    if canonical_sha256(value) != MANIFEST['prepared_sha256'][relative_path]:
        raise ValueError(f'Prepared input SHA-256 mismatch: {relative_path}')


def verify_prepared_directory(prepared_dir, sites=None, *, quality=False):
    """Validate each required input before any scoring or artifact output."""
    for relative_path in MANIFEST['prepared_sha256']:
        if sites is not None and relative_path.split('/', 1)[0] not in sites:
            continue
        if not quality and relative_path.endswith('/hour_quality.json'):
            continue
        verify_prepared_value(relative_path, read_json(prepared_dir / relative_path))
