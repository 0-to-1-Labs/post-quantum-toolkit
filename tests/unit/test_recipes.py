"""The log shipper recipes, the dashboard, and the unit file (MON-R11, MON-R12; plan M5.10)."""

from __future__ import annotations

import json
import re
import tomllib

from pqtk_harness.versions import REPO_ROOT

RECIPES = REPO_ROOT / "recipes"
METRICS = {
    "pqtk_tls_handshakes_total": {"class", "group", "tls_version"},
    "pqtk_tls_unknown_total": {"reason"},
    "pqtk_tls_cert_signatures_total": {"class"},
    "pqtk_tls_classical_clients": {"client"},
    "pqtk_monitor_lines_total": {"result"},
}


def group_table() -> dict[str, tuple[str, str]]:
    """Each spelling of `profiles.toml`, in lower case, with the canonical name and the class."""
    groups = tomllib.loads((REPO_ROOT / "profiles.toml").read_text())["groups"]
    table = {}
    for name, info in groups.items():
        for spelling in [name, *info.get("aliases", [])]:
            table[spelling.lower()] = (name, info["class"])
    return table


def test_the_vector_group_table_equals_profiles_toml() -> None:
    text = (RECIPES / "vector" / "vector.yaml").read_text()
    found = {
        key: (name, group_class)
        for key, name, group_class in re.findall(r'"([^"]+)": \["([^"]+)", "(\w+)"\]', text)
    }
    assert found == group_table()


def test_the_fluent_bit_group_table_equals_profiles_toml() -> None:
    text = (RECIPES / "fluent-bit" / "fluent-bit.yaml").read_text()
    found = {
        key: (name, group_class)
        for key, name, group_class in re.findall(r'\["([^"]+)"\] = \{"([^"]+)", "(\w+)"\}', text)
    }
    assert found == group_table()


def test_each_recipe_states_what_it_does_not_do() -> None:
    for path in (RECIPES / "vector" / "vector.yaml", RECIPES / "fluent-bit" / "fluent-bit.yaml"):
        text = path.read_text()
        assert "no store, no report, and no readiness verdict" in text
        assert "pqtk_tls_handshakes_total{class, group, tls_version}" in text
        assert "It never counts as hybrid" in text
        # The exporter stays on localhost.
        assert "127.0.0.1" in text
        assert "0.0.0.0" not in text  # noqa: S104


def expressions(text: str) -> list[str]:
    return re.findall(r"pqtk_\w+(?:\{[^}]*\})?", text)


def check_metric_use(text: str) -> None:
    """Every metric in an expression exists, with labels that the monitor has."""
    used = expressions(text)
    assert used
    for use in used:
        name = use.split("{")[0]
        assert name in METRICS, name
        for label in re.findall(r"(\w+)=", use):
            assert label in METRICS[name], use


def test_the_dashboard_passes_the_lint() -> None:
    dashboard = json.loads((RECIPES / "grafana" / "dashboard.json").read_text())
    assert dashboard["uid"] == "pqtk-tls-coverage"
    assert dashboard["schemaVersion"] >= 36
    panels = dashboard["panels"]
    assert len(panels) >= 8
    ids = [panel["id"] for panel in panels]
    assert len(ids) == len(set(ids))
    cells = set()
    for panel in panels:
        assert panel["title"]
        assert panel["type"] in {"stat", "timeseries", "table"}
        assert panel["datasource"] == {"type": "prometheus", "uid": "${datasource}"}
        grid = panel["gridPos"]
        assert grid["x"] + grid["w"] <= 24
        for x in range(grid["x"], grid["x"] + grid["w"]):
            for y in range(grid["y"], grid["y"] + grid["h"]):
                assert (x, y) not in cells, f"panel {panel['id']} overlaps another panel"
                cells.add((x, y))
        assert panel["targets"]
        for target in panel["targets"]:
            check_metric_use(target["expr"])
            assert target["expr"].count("(") == target["expr"].count(")")
    assert [v["name"] for v in dashboard["templating"]["list"]] == ["datasource"]


def test_the_alert_rules_use_real_metrics() -> None:
    """`promtool check rules` runs in the e2e suite. This test checks the metric names."""
    text = (RECIPES / "grafana" / "alerts.yaml").read_text()
    check_metric_use(text)
    assert text.count("- alert: ") == 4


def test_the_systemd_unit_runs_the_monitor_with_few_rights() -> None:
    text = (REPO_ROOT / "packaging" / "systemd" / "pqtk-monitor.service").read_text()
    assert "ExecStart=/usr/local/bin/pqtk-monitor run --input " in text
    assert "--listen 127.0.0.1:9145" in text
    for setting in ("DynamicUser=yes", "NoNewPrivileges=yes", "ProtectSystem=strict",
                    "CapabilityBoundingSet=\n", "StateDirectory=pqtk-monitor"):  # fmt: skip
        assert setting in text, setting
    assert "This file is not tested on a systemd host yet." in text
