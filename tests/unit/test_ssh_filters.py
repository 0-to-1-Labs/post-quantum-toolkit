"""The report filters of the SSH playbooks (specs/07; SSH-R1, SSH-R10, SSH-R15, SSH-R19)."""

import importlib.util
import tomllib
from collections.abc import Sequence
from types import ModuleType
from typing import Any

import pytest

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


FORKY = (
    *HYBRID_HOST[:6],
    ("service", "ssh"),
    ("dropin-dir", "/etc/ssh/sshd_config.d"),
    ("client-dropin-dir", "/etc/ssh/ssh_config.d"),
    ("key-known", "ssh-ed25519"),
    ("key-known", "ssh-mldsa44-ed25519"),
    ("server", "hostkeyalgorithms", "ssh-ed25519,ssh-rsa,rsa-sha2-512,ssh-mldsa44-ed25519"),
    ("client", "hostkeyalgorithms", "ssh-ed25519,rsa-sha2-512,ssh-mldsa44-ed25519"),
    ("hostkey", "/etc/ssh/ssh_host_ed25519_key.pub", "256 SHA256:ghi root@host (ED25519)"),
    ("keyuse-log", "journal"),
    ("keyuse", "ann", "SHA256:def", "2026-12-01T10:00:00+00:00"),
    ("keyuse", "ann", "SHA256:def", "2026-12-05T10:00:00+00:00"),
    ("keyuse", "bob", "SHA256:def", "2026-12-06T10:00:00+00:00"),
)
PATHS = {"pq": "/etc/ssh/ssh_host_mldsa44_ed25519_key", "rsa": "/etc/ssh/ssh_host_pqtk_rsa3072_key"}


def test_the_host_key_role_needs_the_pq_key_type() -> None:
    old = parse(facts(*HYBRID_HOST))
    assert old["hostkey_role_supported"] is False
    assert any("has no PQ host key type" in text for text in old["findings"])
    # The experimental name of OpenSSH 10.4 and 10.5 is not the type.
    early = parse(facts(*HYBRID_HOST, ("key-known", "ssh-mldsa44-ed25519@openssh.com")))
    assert early["hostkey_role_supported"] is False
    assert parse(facts(*FORKY))["hostkey_role_supported"] is True
    # A host with host certificates: the role does not sign, so it stops.
    signed = parse(facts(*FORKY, ("host-certificates", "yes")))
    assert signed["hostkey_role_supported"] is False
    assert any("this role does not sign" in text for text in signed["findings"])


def test_the_host_key_plan_adds_first_and_removes_later() -> None:
    module = plugin()
    host = parse(facts(*FORKY))
    add = module.hostkey_plan(host, SSH_DATA, "pq-required", "add", PATHS)
    assert add["hostkeys"] == [
        PATHS["pq"], PATHS["rsa"], "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key"
    ]  # fmt: skip
    assert add["hostkeyalgorithms"] == ["ssh-mldsa44-ed25519", "ssh-ed25519", "ssh-rsa",
                                        "rsa-sha2-512"]  # fmt: skip
    assert add["old"] == ["/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key"]
    last = module.hostkey_plan(host, SSH_DATA, "compat", "add", PATHS)
    assert last["hostkeyalgorithms"][-1] == "ssh-mldsa44-ed25519"
    remove = module.hostkey_plan(host, SSH_DATA, "pq-required", "remove", PATHS)
    assert remove["hostkeys"] == [PATHS["pq"], PATHS["rsa"]]
    # The SHA-1 form `ssh-rsa` does not stay.
    assert remove["hostkeyalgorithms"] == ["ssh-mldsa44-ed25519", "rsa-sha2-512"]
    effective = "HostKeyAlgorithms ssh-mldsa44-ed25519,rsa-sha2-512\n" + "".join(
        f"HostKey {file}\n" for file in remove["hostkeys"]
    )
    assert module.hostkey_check(effective, remove) == ""
    assert "not the planned ones" in module.hostkey_check(effective, add)


def test_the_option_for_pq_user_keys_adds_the_type_to_the_accepted_list() -> None:
    """SSH-R30."""
    module = plugin()
    policy = (*FORKY, ("server", "pubkeyacceptedalgorithms", "ssh-ed25519,rsa-sha2-512"))
    host = parse(facts(*policy))
    assert host["pq_user_keys_accepted"] is False
    assert any("refuses a login with a PQ user key" in text for text in host["findings"])
    off = module.hostkey_plan(host, SSH_DATA, "pq-required", "add", PATHS)
    assert off["pubkeyacceptedalgorithms"] == [] and "PubkeyAccepted" not in off["dropin"]
    on = module.hostkey_plan(host, SSH_DATA, "pq-required", "add", PATHS, True)
    assert on["pubkeyacceptedalgorithms"] == ["ssh-mldsa44-ed25519", "ssh-ed25519", "rsa-sha2-512"]
    assert on["dropin"].splitlines()[-1] == (
        "PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512"
    )
    effective = on["dropin"].replace("# Written", "port 22\n# Written")
    assert module.hostkey_check(effective, on) == ""
    assert "PubkeyAcceptedAlgorithms" in module.hostkey_check(
        effective.replace(
            "PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,", "PubkeyAcceptedAlgorithms "
        ),
        on,
    )
    # A host that accepts the type already has no finding.
    fine = parse(facts(*FORKY, ("server", "pubkeyacceptedalgorithms", "ssh-mldsa44-ed25519")))
    assert fine["pq_user_keys_accepted"] is True
    assert not any("refuses a login" in text for text in fine["findings"])


def test_the_host_key_plan_fails_closed_with_incomplete_facts() -> None:
    module = plugin()
    host = parse(facts(*FORKY))
    host["server"]["hostkeyalgorithms"] = []
    for step in ("add", "remove", "other"):
        try:
            module.hostkey_plan(host, SSH_DATA, "pq-required", step, PATHS)
        except ValueError:
            continue
        raise AssertionError("the plan must stop")


def test_a_user_key_gets_the_last_login_of_its_owner_from_the_log() -> None:
    host = parse(facts(*FORKY))
    assert host["key_use_log"] == "journal"
    # The key of `ann`: the later of her two lines. The line of `bob` is another account.
    assert host["user_keys"][0]["last_use"] == "2026-12-05T10:00:00+00:00"
    assert parse(facts(*HYBRID_HOST))["user_keys"][0]["last_use"] is None
    text = plugin().user_key_text({"hosts": {"h": host}})
    assert "last use: 2026-12-05T10:00:00+00:00" in text
    assert "Keys: 1. Hybrid: 0. Classical: 1. Weak today: 0." in text
    assert "Hosts that know the PQ key type: h." in text
    assert "safe" not in text.lower()


def test_the_client_plan_equals_the_fragment_of_the_generator() -> None:
    """One rule in two places: the Ansible filter and `pqtk-config ssh-client`."""
    from pqtk_config import ssh_client

    module = plugin()
    host = parse(facts(*FORKY))
    for profile in ("pq-required", "compat"):
        plan = module.client_plan(host, SSH_DATA, profile)
        made = ssh_client.fragment(
            host["kex_supported"], host["key_types_supported"],
            host["client"]["kexalgorithms"], host["client"]["hostkeyalgorithms"],
            profile, SSH_DATA,
        )  # fmt: skip
        assert plan["kexalgorithms"] == made.kex
        assert plan["hostkeyalgorithms"] == made.host_keys
        assert plan["dropin"].splitlines()[1:] == made.text.splitlines()[1:]
    strict = module.client_plan(host, SSH_DATA, "pq-required")
    assert strict["kexalgorithms"] == ["mlkem768x25519-sha256"]
    assert strict["hostkeyalgorithms"][0] == "ssh-mldsa44-ed25519"
    # On a host with a crypto policy, the policy sets the key exchange: no line in the file.
    policy = module.client_plan(parse(facts(*FORKY, ("crypto-policy", "DEFAULT"))), SSH_DATA,
                                "pq-required")  # fmt: skip
    assert policy["method"] == "policy" and "KexAlgorithms" not in policy["dropin"]


def test_the_generator_refuses_a_client_with_no_hybrid_algorithm() -> None:
    from pqtk_config import ssh_client

    known = ["curve25519-sha256"]
    try:
        ssh_client.fragment(known, [], known, [], "pq-required", SSH_DATA)
    except ssh_client.SshClientError as error:
        assert "no hybrid key exchange" in str(error)
    else:
        raise AssertionError("a client with no hybrid algorithm must stop the tool")
    made = ssh_client.fragment(["mlkem768x25519-sha256", *known], [], known, [], "compat", SSH_DATA)
    assert made.kex == ["mlkem768x25519-sha256", "curve25519-sha256"]
    assert any("not protected" in warning for warning in made.warnings)
    assert any("no PQ host key type" in warning for warning in made.warnings)


def test_the_command_asks_the_ssh_binary_and_prints_the_fragment(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """GEN-R21, SSH-R27: stdout is the fragment alone; a host with no ssh is refused."""
    from pqtk_config import cli, ssh_client

    answers = {
        ("ssh", "-Q", "kex"): "curve25519-sha256\nmlkem768x25519-sha256\n",
        ("ssh", "-Q", "key"): "ssh-ed25519\n",
        ("ssh", "-F", "none", "-G", "localhost"): "port 22\nkexalgorithms curve25519-sha256\n",
    }
    asked: list[tuple[str, ...]] = []

    def run(command: Sequence[str]) -> str | None:
        asked.append(tuple(command))
        return answers.get(tuple(command))

    monkeypatch.setattr(ssh_client, "local_runner", run)
    monkeypatch.setattr(ssh_client.for_this_host, "__defaults__", (run,))
    assert cli.main(["ssh-client"]) == 0
    out = capsys.readouterr()
    assert out.out.splitlines()[1:] == ["Host *", "    KexAlgorithms mlkem768x25519-sha256"]
    assert "refuses a server that has no hybrid key exchange" in out.err
    assert sorted(asked) == sorted(answers)
    answers.clear()
    assert cli.main(["ssh-client"]) == cli.EXIT_REFUSED
    assert "found no ssh command" in capsys.readouterr().err
