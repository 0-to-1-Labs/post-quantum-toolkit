"""The report filters of the distro remediation (specs/03; DST-R1, DST-R8, DST-R18)."""

import importlib.util
from types import ModuleType
from typing import Any

from pqtk_harness.versions import REPO_ROOT

PLUGIN = REPO_ROOT / "ansible" / "filter_plugins" / "pqtk_frontend.py"
SCRIPT = (
    REPO_ROOT / "ansible" / "roles" / "pqtk_frontend_facts" / "files" / "pqtk-frontend-facts.sh"
)


def plugin() -> ModuleType:
    spec = importlib.util.spec_from_file_location("pqtk_frontend", PLUGIN)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def facts(*lines: tuple[str, ...]) -> dict[str, Any]:
    text = "\n".join("\t".join(row) for row in (*lines, ("end", "ok"))) + "\n"
    result: dict[str, Any] = plugin().parse_facts(text)
    return result


DEBIAN_12 = (
    ("os", "debian", "12", "Debian GNU/Linux 12 (bookworm)"),
    ("openssl", "3.0.22"),
    ("systemd", "yes"),
    ("server", "nginx", "1.22.1-9+deb12u12"),
    ("listen", "80", "nginx"),
    ("listen", "443", "nginx"),
    ("listen", "22", "sshd"),
    ("cert", "nginx", "/etc/ssl/site/tls.crt"),
    ("key", "nginx", "/etc/ssl/site/tls.key"),
    ("runtime", "podman", "4.3.1"),
)


def test_an_old_openssl_is_a_finding_that_names_the_tools_of_the_host() -> None:
    """DST-R18."""
    host = facts(*DEBIAN_12)
    assert host["supported"] is True and host["openssl_has_hybrid"] is False
    assert host["key_files"] == [{"server": "nginx", "file": "/etc/ssl/site/tls.key"}]
    assert "curl, monitoring checks" in host["findings"][0]
    assert plugin().probe_ports(host) == [443]


def test_a_distribution_outside_version_1_is_not_changed() -> None:
    """DST-R1."""
    host = facts(("os", "debian", "13", "Debian GNU/Linux 13 (trixie)"), ("openssl", "3.5.9"))
    assert host["supported"] is False and host["openssl_has_hybrid"] is True
    assert any("changes nothing on this host" in text for text in host["findings"])
    old = facts(("os", "ubuntu", "20.04", "Ubuntu 20.04"), ("openssl", "1.1.1f"))
    assert old["supported"] is False and old["openssl_has_hybrid"] is False


def test_the_outside_check_goes_into_the_report() -> None:
    module = plugin()
    host = module.add_probes(
        facts(*DEBIAN_12),
        [module.with_port(({"ok": True, "negotiated_group": "X25519", "group_class": "classical"},
                           443))],
    )  # fmt: skip
    assert host["probes"][0]["port"] == 443
    assert any("Port 443: the probe negotiated X25519" in text for text in host["findings"])
    table = module.report_table({"hosts": {"web1": host}})
    assert "X25519 (classical)" in table and "debian 12" in table and "nginx 1.22.1" in table
    assert "safe" not in table.lower()
    front = module.add_probes(
        facts(*DEBIAN_12, ("frontend", "a", "yes", "yes")),
        [module.with_port(({"ok": True, "negotiated_group": "X25519MLKEM768",
                            "group_class": "hybrid"}, 443))],
    )  # fmt: skip
    assert front["frontend"] == {"method": "a", "active": True, "port_moved": True}
    assert not any("the probe negotiated" in text for text in front["findings"])
    assert "method a, active, public port moved" in module.report_table({"hosts": {"w": front}})


def test_output_that_stops_early_is_an_error() -> None:
    result: dict[str, Any] = plugin().parse_facts("os\tdebian\t12\tDebian\n")
    assert result["errors"] == ["the facts script did not finish"]


def test_the_facts_script_reads_no_key_content() -> None:
    """The script prints the path of a key. It has no command that reads a key file."""
    text = SCRIPT.read_text()
    for word in ("cat /etc/ssl", "BEGIN", "openssl pkey", "openssl rsa", "openssl ec "):
        assert word not in text
