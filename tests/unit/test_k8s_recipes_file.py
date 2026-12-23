"""The controller recipes name groups and cipher suites. They must equal `profiles.toml`
(the one place for a group list), and each recipe must state what spec 04 asks."""

from __future__ import annotations

import tomllib

from pqtk_harness.versions import REPO_ROOT

RECIPES = REPO_ROOT / "k8s" / "recipes"
PROFILE = tomllib.loads((REPO_ROOT / "profiles.toml").read_text())["profiles"]["pq-required"]
HYBRID = PROFILE["tiers"][0]["groups"]
SPEC_LIST = {
    "traefik", "envoy-gateway", "istio", "cilium", "kgateway", "nginx-gateway-fabric",
    "haproxy-ingress", "contour",
}  # fmt: skip


def recipes() -> dict[str, dict[str, object]]:
    return {
        path.parent.name: tomllib.loads(path.read_text()) for path in RECIPES.glob("*/recipe.toml")
    }


def test_each_controller_of_the_spec_has_a_directory() -> None:
    assert set(recipes()) == SPEC_LIST


def test_each_recipe_states_what_the_spec_asks() -> None:
    for name, recipe in recipes().items():
        for key in ("controller", "version", "tested", "api", "confidence", "setting", "mesh_mtls"):
            assert recipe.get(key), (name, key)
        assert recipe["confidence"] in ("tested", "untested"), name
        assert (RECIPES / name / "README.md").is_file(), name
        assert (RECIPES / name / "install.sh").is_file(), name
        readme = (RECIPES / name / "README.md").read_text()
        assert str(recipe["version"]) in readme, name
        assert "Mesh-internal mTLS" in readme, name
    # K8S-R11: for Istio the setting does not cover mesh-internal mTLS.
    assert str(recipes()["istio"]["mesh_mtls"]).startswith("No.")


def test_the_group_of_each_recipe_is_the_first_hybrid_group_of_the_profile() -> None:
    for name, recipe in recipes().items():
        if not recipe.get("has_recipe", True):
            assert not list((RECIPES / name).glob("pq*")), name
            continue
        result = recipe["result"]
        assert isinstance(result, dict)
        assert result["recipe_group"] == HYBRID[0], name
        assert result["recipe_accepts_classical"] is False, name
        settings = [path for path in (RECIPES / name).glob("pq*") if path.is_file()]
        assert settings, name
        assert any(HYBRID[0] in path.read_text() for path in settings), name


def test_a_recipe_with_a_cipher_list_has_the_list_of_the_profile() -> None:
    suites = ":".join(PROFILE["ciphers"])
    found = 0
    for path in RECIPES.glob("*/pq*"):
        text = path.read_text()
        if "TLS_AES_" in text:
            assert suites in text, path
            assert "TLS_AES_128" not in text, path
            found += 1
    assert found == 2  # NGINX Gateway Fabric and HAProxy Ingress
