from pathlib import Path
import runpy
import ssl

import pytest

from nyx4r4.parsers import parse_nmap_xml, parse_openvas

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("path", ["agent/nyx4r4_agent.py", "agent/nyx4r4_mcp_stdio.py", "tools/doctor.py"])
def test_credential_transport(path):
    client = runpy.run_path(str(ROOT / path))
    for url in ["http://example.test", "https://user@example.test", "file:///tmp/data",
                "https://example.test/path", "https://example.test?token=x"]:
        with pytest.raises(ValueError):
            client["_validate_origin"](url)
    for url in ["http://127.0.0.1:9999", "https://example.test", "http://[::1]:9999"]:
        client["_validate_origin"](url)
    assert client["_RejectRedirects"]().redirect_request(None, None, 302, "", {}, "https://example.test") is None


def test_mcp_never_disables_verification(monkeypatch):
    bridge = runpy.run_path(str(ROOT / "agent/nyx4r4_mcp_stdio.py"))
    monkeypatch.setenv("NYX4R4_URL", "https://example.test")
    monkeypatch.setenv("NYX4R4_INSECURE", "1")
    context = bridge["_context"]()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_xml_restrictions():
    parse_nmap_xml("<!DOCTYPE nmaprun><nmaprun/>")
    for parse in [parse_nmap_xml, parse_openvas]:
        with pytest.raises(ValueError, match="disabled"):
            parse("<!DOCTYPE report><report/>")
