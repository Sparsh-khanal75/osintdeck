import io
import zipfile
from pathlib import Path

import pytest
from PIL import Image

from osintdeck.core.models import Severity
from osintdeck.core.registry import Context, registry
from osintdeck.core.validators import ValidationError
from osintdeck.modules.file_forensics import analyse_bytes, entropy, sniff
from osintdeck.modules.ioc_extract import extract

REPORT = """
Threat actor infrastructure (defanged):
  C2: hxxps://update-check[.]xyz/gate.php and 185.220.101[.]45:443
  Phish sender: billing(at)paypa1[.]com, fallback 2001:db8::dead:beef
  Dropper payload.exe -> SHA256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
  MD5 098f6bcd4621d373cade4e832627b4f6, exploits CVE-2023-4966 and cve-2024-3400.
  Techniques: T1566.001, T1059. Ransom wallet bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq
  Not an IOC: report.pdf, 999.1.1.1
"""


def titles(out) -> dict[str, Severity]:
    return {f.title: f.severity for f in out.findings}


def test_extract_report() -> None:
    iocs = extract(REPORT)
    assert iocs["url"] == ["https://update-check.xyz/gate.php"]
    assert iocs["ipv4"] == ["185.220.101.45"]
    assert iocs["ipv6"] == ["2001:db8::dead:beef"]
    assert iocs["email"] == ["billing@paypa1.com"]
    assert set(iocs["domain"]) == {"update-check.xyz", "paypa1.com"}
    assert iocs["sha256"] == ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]
    assert iocs["md5"] == ["098f6bcd4621d373cade4e832627b4f6"]
    assert iocs["cve"] == ["CVE-2023-4966", "CVE-2024-3400"]
    assert iocs["mitre_attack"] == ["T1566.001", "T1059"]
    assert iocs["bitcoin"] == ["bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"]


async def test_ioc_module_defangs_output(ctx: Context, settings) -> None:
    module = registry.get("ioc-extract")
    out = await module.run(module.prepare(REPORT, settings), ctx)
    assert out.data["counts"]["domain"] == 2
    assert "hxxps://update-check[.]xyz/gate[.]php" in out.data["defanged"]["url"]
    with pytest.raises(ValidationError):
        module.prepare("   ", settings)


def test_sniff_and_entropy() -> None:
    assert sniff(b"MZ\x90\x00")[0] == "Windows PE executable"
    assert sniff(b"%PDF-1.7")[0] == "PDF document"
    assert sniff(b"hello")[0] == "unknown / text"
    assert entropy(b"") == 0.0
    assert entropy(b"aaaa") == 0.0
    assert entropy(bytes(range(256)) * 4) == 8.0


def test_disguised_executable() -> None:
    out = analyse_bytes(b"MZ" + b"\x00" * 200 + b"http://203.0.113.9/payload", "invoice.pdf")
    found = titles(out)
    assert found["File extension does not match content"] is Severity.HIGH
    assert found["Windows executable"] is Severity.MEDIUM
    assert out.data["embedded_indicators"]["ipv4"] == ["203.0.113.9"]
    assert len(out.data["sha256"]) == 64


def test_malicious_pdf() -> None:
    pdf = (
        b"%PDF-1.4\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n"
        b"2 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n"
        b"3 0 obj << /Type /Page >> endobj\n"
        b"4 0 obj << /Author (Mallory) /Producer (EvilPDF 1.0) >> endobj\n%%EOF"
    )
    out = analyse_bytes(pdf, "doc.pdf")
    assert out.data["pdf"]["Author"] == "Mallory"
    assert out.data["pdf"]["pages"] == 1
    assert {"/JavaScript", "/JS", "/OpenAction"} <= set(out.data["pdf"]["red_flags"])
    assert titles(out)["PDF contains active content"] is Severity.HIGH


def test_office_macros_and_template_injection() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/vbaProject.bin", b"\x00VBA")
        zf.writestr(
            "word/_rels/settings.xml.rels",
            '<Relationships><Relationship Id="r1" Type="attachedTemplate" '
            'Target="http://198.51.100.3/t.dotm" TargetMode="External"/></Relationships>',
        )
        zf.writestr("docProps/core.xml", "<cp><dc:creator>Eve</dc:creator></cp>")
    out = analyse_bytes(buf.getvalue(), "cv.docm")
    found = titles(out)
    assert found["Document contains VBA macros"] is Severity.HIGH
    assert found["Document loads external resources"] is Severity.HIGH
    assert out.data["office"]["creator"] == "Eve"
    assert "File extension does not match content" not in found  # .docm is a valid OOXML type


def test_image_gps_metadata() -> None:
    image = Image.new("RGB", (8, 8), "red")
    exif = Image.Exif()
    exif[0x010F] = "Canon"  # Make
    exif[0x0110] = "EOS 80D"  # Model
    exif[0x8825] = {1: "N", 2: (27.0, 42.0, 0.0), 3: "E", 4: (85.0, 19.0, 12.0)}
    buf = io.BytesIO()
    image.save(buf, format="JPEG", exif=exif)
    out = analyse_bytes(buf.getvalue(), "photo.jpg")
    assert out.data["exif"]["Make"] == "Canon"
    assert out.data["exif"]["gps"] == {"lat": 27.7, "lon": 85.32}
    assert titles(out)["Image contains GPS coordinates"] is Severity.MEDIUM


async def test_file_module_prepare_limits(ctx: Context, settings, tmp_path: Path) -> None:
    module = registry.get("file-forensics")
    with pytest.raises(ValidationError, match="not found"):
        module.prepare(str(tmp_path / "missing.bin"), settings)
    small = tmp_path / "notes.txt"
    small.write_text("hello world")
    out = await module.run(module.prepare(str(small), settings), ctx)
    assert out.data["filename"] == "notes.txt"
    big = tmp_path / "big.bin"
    big.write_bytes(b"\0" * (settings.max_upload_mb * 1024 * 1024 + 1))
    with pytest.raises(ValidationError, match="larger"):
        module.prepare(str(big), settings)
