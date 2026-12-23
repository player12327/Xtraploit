"""Small deterministic text-only PDF writer for frozen reports."""

from collections.abc import Iterable
from itertools import batched
from textwrap import wrap

ROWS = 50


def _rows(lines: Iterable[str]):
    for line in lines:
        safe = line.encode("ascii", "backslashreplace").decode()
        safe = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in safe)
        yield from wrap(safe, 94, break_on_hyphens=False) or [""]


def _page(rows: tuple[str, ...], number: int, total: int) -> bytes:
    # All supplied text is converted to hex strings, never PDF syntax.
    parts = [
        "0.08 0.20 0.34 rg 42 728 528 2 re f",
        "BT /H 14 Tf 42 744 Td (Xtraploit   /   Evidence report) Tj ET",
        "BT /M 9 Tf 42 704 Td 13 TL",
    ]
    for row in rows:
        parts.append(f"<{row.encode('ascii').hex()}> Tj T*")
    parts.append("ET 0.42 0.51 0.60 rg 42 48 528 1 re f")
    parts.append(f"BT /M 9 Tf 42 30 Td (Page {number} of {total}) Tj ET")
    return ("\n".join(parts) + "\n").encode("ascii")


def text_pdf(lines: Iterable[str]) -> bytes:
    pages = list(batched(_rows(lines), ROWS)) or [("",)]
    kids = " ".join(f"{5 + 2 * i} 0 R" for i in range(len(pages)))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Count {len(pages)} /Kids [{kids}] >>".encode(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
    ]
    for index, rows in enumerate(pages, start=1):
        stream = _page(rows, index, len(pages))
        objects.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /H 3 0 R /M 4 0 R >> >> "
            + f"/Contents {len(objects) + 2} 0 R >>".encode()
        )
        objects.append(
            f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream"
        )
    pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf.extend(f"{index} 0 obj\n".encode() + obj + b"\nendobj\n")
    start = len(pdf)
    size = len(objects) + 1
    pdf.extend(f"xref\n0 {size}\n0000000000 65535 f \n".encode())
    for offset in offsets:
        pdf.extend(f"{offset:010d} 00000 n \n".encode())
    pdf.extend(f"trailer\n<< /Size {size} /Root 1 0 R >>\n".encode())
    pdf.extend(f"startxref\n{start}\n%%EOF\n".encode())
    return bytes(pdf)
