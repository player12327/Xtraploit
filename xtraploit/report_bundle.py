"""Reproducible ZIP reports. Verify in memory without extracting files."""

import hashlib
import json
import struct
from io import BytesIO
from zipfile import ZIP_STORED, BadZipFile, ZipFile, ZipInfo

MEMBERS = ("report.json", "report.html", "report.pdf")
LIMIT = 8 * 1024 * 1024


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def bundle(files: dict[str, bytes]) -> bytes:
    manifest = {
        "format": "xtraploit-report-v1",
        "files": {
            name: {"sha256": digest(files[name]), "bytes": len(files[name])}
            for name in MEMBERS
        },
    }
    output = BytesIO()
    with ZipFile(output, "w") as archive:
        for name in (*MEMBERS, "manifest.json"):
            info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100600 << 16
            if name == "manifest.json":
                body = json.dumps(manifest, indent=2, sort_keys=True).encode()
            else:
                body = files[name]
            archive.writestr(info, body)
    return output.getvalue()


def verify(data: bytes, expected: str | None = None) -> dict:
    if len(data) > LIMIT:
        raise ValueError("Bundle exceeds size limit")
    actual = digest(data)
    if expected is not None and expected.lower() != actual:
        raise ValueError("Archive digest mismatch")
    # The exporter always writes exactly four stored entries and no comment.
    if (
        len(data) < 22
        or data[-22:-18] != b"PK\x05\x06"
        or data[-12:-10] != b"\x04\x00"
        or data[-2:] != b"\x00\x00"
        or int.from_bytes(data[-10:-6], "little") > 1024
    ):
        raise ValueError("Invalid report directory")
    try:
        with ZipFile(BytesIO(data)) as archive:
            if archive.namelist() != [*MEMBERS, "manifest.json"]:
                raise ValueError("Unexpected report files")
            for info in archive.infolist():
                if (
                    info.compress_type != ZIP_STORED
                    or info.file_size != info.compress_size
                    or info.file_size > LIMIT
                    or info.flag_bits
                ):
                    raise ValueError("Invalid report member")
            files = {name: archive.read(name) for name in MEMBERS}
    except (BadZipFile, OSError, EOFError, struct.error, RuntimeError) as exc:
        raise ValueError("Unreadable report archive") from exc
    # Rebuilding also checks every manifest field and rejects hidden data.
    if data != bundle(files):
        raise ValueError("Report archive or manifest mismatch")
    return {"sha256": actual, "files": list(MEMBERS), "matched": expected is not None}
