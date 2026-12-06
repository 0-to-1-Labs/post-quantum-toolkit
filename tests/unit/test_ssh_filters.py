"""The report filters of the SSH playbooks (specs/07; SSH-R1, SSH-R10, SSH-R15, SSH-R19)."""

import importlib.util
import tomllib
from types import ModuleType
from typing import Any

from pqtk_harness.versions import REPO_ROOT

PLUGIN = REPO_ROOT / "ansible" / "filter_plugins" / "pqtk_ssh.py"
SSH_DATA: dict[str, Any] = tomllib.loads((REPO_ROOT / "profiles.toml").read_text())["ssh"]


def plugin() -> ModuleType:
    spec = importlib.util.spec_from_file_location("pqtk_ssh", PLUGIN)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def facts(*lines: tuple[str, ...], version: str = "OpenSSH_9.9p1, OpenSSL 3.5.9") -> str:
    rows = [("version", version), *lines, ("end", "ok")]
    return "\n".join("\t".join(row) for row in rows) + "\n"


def parse(text: str) -> dict[str, Any]:
    result: dict[str, Any] = plugin().parse_facts(text, SSH_DATA, "8.9")
    return result


HYBRID_HOST = (
    ("kex-known", "mlkem768x25519-sha256"),
    ("kex-known", "curve25519-sha256"),
    ("server", "kexalgorithms",
     "mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com"),
    ("client", "kexalgorithms", "curve25519-sha256"),
    ("hostkey", "/etc/ssh/ssh_host_rsa_key.pub", "2048 SHA256:abc root@host (RSA)"),
    ("userkey", "ann", "/home/ann/.ssh/authorized_keys", "256 SHA256:def a comment (x) (ED25519)"),
    ("service", "ssh"),
    ("dropin-dir", "/etc/ssh/sshd_config.d"),
)  # fmt: skip


def test_the_classes_come_from_the_data_file() -> None:
    host = parse(facts(*HYBRID_HOST))
    assert host["openssh_version"] == "9.9"
    # The protocol flag at the end of the server list is not an algorithm.
    assert host["server"]["kexalgorithms"] == ["mlkem768x25519-sha256", "curve25519-sha256"]
    assert host["server"]["kex_classes"] == ["hybrid", "classical"]
    assert host["client"]["has_hybrid"] is False
    assert host["role_supported"] is True
    assert any("classical key exchange also" in text for text in host["findings"])
    assert any("client of this host offers no hybrid" in text for text in host["findings"])


def test_a_key_has_a_class_and_a_weak_mark() -> None:
    host = parse(facts(*HYBRID_HOST))
    assert host["host_keys"] == [
        {"file": "/etc/ssh/ssh_host_rsa_key.pub", "type": "RSA", "bits": 2048,
         "fingerprint": "SHA256:abc", "class": "classical", "weak": True}
    ]  # fmt: skip
    assert host["user_keys"][0]["type"] == "ED25519"
    assert host["user_keys"][0]["weak"] is False
    module = plugin()
    assert module.key_class("MLDSA44-ED25519") == "hybrid"
    assert module.key_class("ECDSA-SK") == "classical"
    assert module.key_class("NEW-TYPE") == "unknown"


def test_a_large_classical_key_is_not_called_safe() -> None:
    line = ("hostkey", "/etc/ssh/k.pub", "4096 SHA256:abc root@host (RSA)")
    host = parse(facts(*HYBRID_HOST[:4], *HYBRID_HOST[6:], line))
    assert host["host_keys"][0]["class"] == "classical"
    assert host["host_keys"][0]["weak"] is False
    assert any("Each host key is classical" in text for text in host["findings"])
    assert "safe" not in " ".join(host["findings"]).lower()


def test_the_role_stops_below_the_floor_and_with_no_hybrid_and_in_fips_mode() -> None:
    old = parse(facts(version="OpenSSH_7.4p1, OpenSSL 1.0.2k-fips"))
    assert old["role_supported"] is False
    assert old["findings"][0].startswith("OpenSSH 7.4 is older than 8.9.")
    none = parse(facts(("kex-known", "curve25519-sha256")))
    assert none["role_supported"] is False
    assert "no hybrid key exchange algorithm" in none["findings"][0]
    fips = parse(facts(*HYBRID_HOST, ("fips", "1")))
    assert fips["role_supported"] is False
    assert "FIPS mode" in fips["findings"][0]
    unknown = parse(facts(version="something else"))
    assert unknown["role_supported"] is False
    # No systemd service: no automatic revert is possible, so the role stops.
    no_service = parse(facts(*HYBRID_HOST[:6], ("dropin-dir", "/etc/ssh/sshd_config.d")))
    assert no_service["role_supported"] is False
    assert "no automatic revert" in no_service["findings"][0]
    no_include = parse(facts(*HYBRID_HOST[:6], ("service", "sshd")))
    assert no_include["role_supported"] is False
    with_policy = parse(facts(*HYBRID_HOST[:6], ("service", "sshd"), ("crypto-policy", "DEFAULT")))
    assert with_policy["role_supported"] is True


def test_the_plan_takes_the_hybrid_algorithms_that_the_host_knows() -> None:
    module = plugin()
    host = parse(facts(*HYBRID_HOST))
    strict = module.kex_plan(host, "pq-required")
    assert strict["method"] == "dropin"
    assert strict["kexalgorithms"] == ["mlkem768x25519-sha256"]
    assert strict["dropin"].endswith("KexAlgorithms mlkem768x25519-sha256\n")
    compat = module.kex_plan(host, "compat")
    assert compat["kexalgorithms"] == ["mlkem768x25519-sha256", "curve25519-sha256"]
    policy = parse(facts(*HYBRID_HOST, ("crypto-policy", "DEFAULT")))
    assert module.kex_plan(policy, "pq-required")["method"] == "policy"
    try:
        module.kex_plan(host, "cnsa")
    except ValueError as error:
        assert "no profile 'cnsa'" in str(error)
    else:
        raise AssertionError("an unknown profile must stop the role")


def test_the_check_of_the_effective_list_fails_closed() -> None:
    check = plugin().kex_check
    hybrid_only = "port 22\nkexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512\n"
    mixed = "kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n"
    assert check(hybrid_only, SSH_DATA, "pq-required") == ""
    assert "classical algorithm: curve25519-sha256" in check(mixed, SSH_DATA, "pq-required")
    assert check(mixed, SSH_DATA, "compat") == ""
    wrong_order = "kexalgorithms curve25519-sha256,mlkem768x25519-sha256\n"
    assert "starts with a classical" in check(wrong_order, SSH_DATA, "compat")
    assert "no KexAlgorithms line" in check("port 22\n", SSH_DATA, "pq-required")


def test_output_that_stops_early_is_an_error() -> None:
    host = parse("version\tOpenSSH_9.9p1\n")
    assert host["errors"] == ["the facts script did not finish"]


def test_the_table_has_one_row_per_host_and_the_findings() -> None:
    report = {"hosts": {"b": parse(facts(*HYBRID_HOST)), "a": parse(facts(version="OpenSSH_7.4"))}}
    table = plugin().report_table(report).splitlines()
    assert table[0].startswith("host")
    assert table[2].startswith("a ") and table[2].endswith("stops")
    assert table[3].startswith("b ") and "hybrid first" in table[3]
    assert any(line.startswith("a: OpenSSH 7.4 is older than 8.9.") for line in table)
