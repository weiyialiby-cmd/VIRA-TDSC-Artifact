"""Verify or regenerate the file-level SHA-256 inventory for the published field replay."""
import argparse
from field_protocol import HERE, archive_text, digest_file, require

MANIFEST = HERE/"SHA256SUMS"


def manifest_text():
    """Hash the published subtree in canonical path order and omit the inventory itself."""
    paths=sorted((p for p in HERE.rglob("*") if p.is_file() and p!=MANIFEST and "__pycache__" not in p.parts),
                 key=lambda p:p.relative_to(HERE).as_posix())
    return "".join(f"{digest_file(p)}  {p.relative_to(HERE).as_posix()}\n" for p in paths)


def verify_field_archive():
    """Return the number of files whose names and byte digests match the local release inventory."""
    expected=manifest_text()
    require(MANIFEST.read_text(encoding="utf-8")==expected,"Field SHA-256 inventory mismatch")
    return len(expected.splitlines())


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-manifest",action="store_true")
    if parser.parse_args().write_manifest:
        content=manifest_text()
        with archive_text(MANIFEST) as stream:
            stream.write(content)
    print(f"Verified {verify_field_archive()} field files.")
