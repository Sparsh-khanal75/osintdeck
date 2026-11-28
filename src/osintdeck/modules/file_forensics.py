"""Static file triage: hashes, true type, entropy, EXIF/GPS, PDF and Office red flags.

The file is never executed. Everything is computed from its bytes.
"""

from __future__ import annotations

import hashlib
import io
import math
import re
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

from osintdeck.config import Settings
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import ValidationError
from osintdeck.modules.ioc_extract import extract

MAGIC: list[tuple[bytes, str, tuple[str, ...]]] = [
    (b"MZ", "Windows PE executable", ("exe", "dll", "sys", "scr", "cpl")),
    (b"\x7fELF", "ELF executable", ("", "so", "bin", "elf")),
    (b"%PDF-", "PDF document", ("pdf",)),
    (
        b"PK\x03\x04",
        "ZIP / Office Open XML",
        (
            "zip",
            "docx",
            "docm",
            "dotx",
            "dotm",
            "xlsx",
            "xlsm",
            "pptx",
            "pptm",
            "odt",
            "ods",
            "epub",
            "jar",
            "apk",
        ),
    ),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 (legacy Office)", ("doc", "xls", "ppt", "msg")),
    (b"\x89PNG\r\n\x1a\n", "PNG image", ("png",)),
    (b"\xff\xd8\xff", "JPEG image", ("jpg", "jpeg")),
    (b"GIF8", "GIF image", ("gif",)),
    (b"{\\rtf", "RTF document", ("rtf", "doc")),
    (b"Rar!\x1a\x07", "RAR archive", ("rar",)),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", ("7z",)),
    (b"\x1f\x8b", "GZIP archive", ("gz", "tgz")),
    (b"#!", "Script with shebang", ("sh", "py", "pl", "")),
]
PDF_RED_FLAGS = (
    "/JavaScript",
    "/JS",
    "/OpenAction",
    "/AA",
    "/Launch",
    "/EmbeddedFile",
    "/RichMedia",
)
PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")


def sniff(data: bytes) -> tuple[str, tuple[str, ...]]:
    for magic, label, exts in MAGIC:
        if data.startswith(magic):
            return label, exts
    return "unknown / text", ()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum(c / total * math.log2(c / total) for c in counts.values()), 3)


def exif_metadata(data: bytes) -> dict[str, Any]:
    from PIL import ExifTags, Image

    try:
        image = Image.open(io.BytesIO(data))
        exif = image.getexif()
    except Exception:  # Pillow raises a wide range of errors on corrupt input
        return {}
    meta: dict[str, Any] = {"dimensions": f"{image.width}x{image.height}"}
    for tag_id, value in exif.items():
        name = ExifTags.TAGS.get(tag_id, str(tag_id))
        if name in {"Make", "Model", "Software", "DateTime", "Artist", "Copyright"}:
            meta[name] = str(value)
    gps = exif.get_ifd(ExifTags.IFD.GPSInfo)
    if gps:
        coords = _gps_to_decimal(gps)
        meta["gps"] = coords or {"raw": {str(k): str(v) for k, v in gps.items()}}
    return meta


def _gps_to_decimal(gps: dict[int, Any]) -> dict[str, float] | None:
    try:

        def conv(values: Any, ref: str) -> float:
            d, m, s = (float(v) for v in values)
            dec = d + m / 60 + s / 3600
            return round(-dec if ref in {"S", "W"} else dec, 6)

        return {"lat": conv(gps[2], gps[1]), "lon": conv(gps[4], gps[3])}
    except (KeyError, TypeError, ValueError, ZeroDivisionError):
        return None


def pdf_metadata(data: bytes) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    for key in ("Author", "Creator", "Producer", "Title", "CreationDate", "ModDate"):
        match = re.search(rb"/" + key.encode() + rb"\s*\(([^)]{0,200})\)", data)
        if match:
            meta[key] = match.group(1).decode("latin-1", errors="replace")
    meta["red_flags"] = sorted(
        {
            flag
            for flag in PDF_RED_FLAGS
            if re.search(re.escape(flag.encode()) + rb"[\s/<(\[]", data)
        }
    )
    meta["pages"] = len(re.findall(rb"/Type\s*/Page[^s]", data))
    return meta


def office_metadata(data: bytes) -> dict[str, Any]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            meta: dict[str, Any] = {"entries": len(names)}
            meta["has_macros"] = any(n.lower().endswith("vbaproject.bin") for n in names)
            meta["external_relationships"] = []
            for name in names:
                if name.endswith(".rels"):
                    rels = zf.read(name)[:200_000].decode("utf-8", errors="replace")
                    meta["external_relationships"] += re.findall(
                        r'Target="(https?://[^"]+)"[^>]*TargetMode="External"', rels
                    )
            if "docProps/core.xml" in names:
                core = zf.read("docProps/core.xml").decode("utf-8", errors="replace")
                for tag in ("creator", "lastModifiedBy", "created", "modified"):
                    match = re.search(rf"<[^>]*{tag}[^>]*>([^<]+)<", core)
                    if match:
                        meta[tag] = match.group(1)
            return meta
    except zipfile.BadZipFile:
        return {}


def analyse_bytes(data: bytes, filename: str) -> Output:
    label, expected_exts = sniff(data)
    ext = Path(filename).suffix.lower().lstrip(".")
    ent = entropy(data)
    out = Output(
        data={
            "filename": filename,
            "size": len(data),
            "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
            "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "detected_type": label,
            "extension": ext,
            "entropy": ent,
        }
    )

    if expected_exts and ext not in expected_exts:
        executable = label in {"Windows PE executable", "ELF executable"}
        out.add(
            "File extension does not match content",
            Severity.HIGH if executable else Severity.MEDIUM,
            f".{ext or '(none)'} but content is {label}",
        )
    if label == "Windows PE executable":
        out.add("Windows executable", Severity.MEDIUM, "Detonate only in an isolated sandbox.")
    if ent > 7.2 and label not in {"ZIP / Office Open XML", "JPEG image", "PNG image",
                                   "GZIP archive", "RAR archive", "7-Zip archive"}:  # fmt: skip
        out.add(f"High entropy ({ent})", Severity.MEDIUM, "Possibly packed or encrypted content.")

    if label in {"JPEG image", "PNG image", "GIF image"}:
        exif = exif_metadata(data)
        out.data["exif"] = exif
        if "gps" in exif:
            out.add("Image contains GPS coordinates", Severity.MEDIUM, str(exif["gps"]))
        if {"Make", "Model", "Software"} & exif.keys():
            out.add("Device/software metadata present", Severity.LOW)
    elif label == "PDF document":
        pdf = pdf_metadata(data)
        out.data["pdf"] = pdf
        if pdf["red_flags"]:
            out.add("PDF contains active content", Severity.HIGH, ", ".join(pdf["red_flags"]))
        if pdf.get("Author"):
            out.add("Author metadata present", Severity.LOW, pdf["Author"])
    elif label == "ZIP / Office Open XML":
        office = office_metadata(data)
        out.data["office"] = office
        if office.get("has_macros"):
            out.add("Document contains VBA macros", Severity.HIGH)
        if office.get("external_relationships"):
            out.add(
                "Document loads external resources",
                Severity.HIGH,
                "Template injection risk: " + ", ".join(office["external_relationships"][:5]),
            )
        if office.get("creator"):
            out.add("Author metadata present", Severity.LOW, office["creator"])
    elif label == "OLE2 (legacy Office)" and b"VBA" in data:
        out.add("Legacy Office file may contain macros", Severity.HIGH)

    strings = b"\n".join(PRINTABLE.findall(data[:5_000_000])).decode("ascii", errors="ignore")
    iocs = extract(strings)
    embedded = {k: v[:50] for k, v in iocs.items() if k in {"url", "ipv4", "domain", "email"}}
    if embedded:
        out.data["embedded_indicators"] = embedded
        if iocs.get("url") or iocs.get("ipv4"):
            out.add(
                "Embedded network indicators",
                Severity.LOW,
                f"{len(iocs.get('url', []))} URL(s), {len(iocs.get('ipv4', []))} IP(s)",
            )
    return out


@register
class FileForensics(OsintModule):
    name = "file-forensics"
    title = "File Forensics"
    description = (
        "Hashes, true file type, entropy, EXIF/GPS, PDF JavaScript and Office macro checks."
    )
    category = "Forensics"
    input_types = (InputType.FILE,)
    cacheable = False

    def prepare(self, target: str, settings: Settings) -> str:
        path = Path(target).expanduser()
        if not path.is_file():
            raise ValidationError(f"file not found: {target}")
        if path.stat().st_size > settings.max_upload_mb * 1024 * 1024:
            raise ValidationError(f"file is larger than {settings.max_upload_mb} MB")
        return str(path)

    async def run(self, target: str, ctx: Context) -> Output:
        path = Path(target)
        return analyse_bytes(path.read_bytes(), path.name)
