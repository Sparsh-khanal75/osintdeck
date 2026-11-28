import json

from typer.testing import CliRunner

from osintdeck import __version__
from osintdeck.cli import app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_modules_json() -> None:
    result = runner.invoke(app, ["modules", "--json"])
    assert result.exit_code == 0
    names = {m["name"] for m in json.loads(result.stdout)}
    assert {"dns", "ioc-extract", "file-forensics"} <= names


def test_defang_refang() -> None:
    assert runner.invoke(app, ["defang", "http://evil.com"]).stdout.strip() == "hxxp://evil[.]com"
    assert runner.invoke(app, ["refang", "hxxp://evil[.]com"]).stdout.strip() == "http://evil.com"


def test_extract_from_stdin_json() -> None:
    result = runner.invoke(
        app, ["extract", "-", "--format", "json"], input="see 198.51.100.23 and CVE-2021-44228"
    )
    assert result.exit_code == 0
    report = json.loads(result.stdout)
    iocs = report["results"][0]["data"]["iocs"]
    assert iocs["ipv4"] == ["198.51.100.23"]
    assert iocs["cve"] == ["CVE-2021-44228"]


def test_run_file_forensics_markdown(tmp_path) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_text("contact admin@example.org")
    out = tmp_path / "report.md"
    result = runner.invoke(app, ["run", "file-forensics", str(sample), "-f", "md", "-o", str(out)])
    assert result.exit_code == 0
    assert "file-forensics" in out.read_text()


def test_run_invalid_target_exits_nonzero() -> None:
    result = runner.invoke(app, ["run", "ip-intel", "192.168.0.1"])
    assert result.exit_code == 1
    assert "private" in result.stdout
