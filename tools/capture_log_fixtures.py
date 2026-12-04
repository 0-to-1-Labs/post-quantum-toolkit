"""Capture real access log lines from each proxy image into tests/fixtures/logs/.

    uv run python tools/capture_log_fixtures.py

Each image serves three hybrid requests, two classical requests, and one
classical TLS 1.2 request. The lines go to one file per image and to
`mixed.log`, which the monitor tests and the log shipper recipes count.
"""

from __future__ import annotations

import time

from pqtk_harness import Harness
from pqtk_harness.harness import docker
from pqtk_harness.images import IMAGES
from pqtk_harness.versions import REPO_ROOT, pinned

OUT = REPO_ROOT / "tests" / "fixtures" / "logs"
REQUESTS = [(3, ""), (2, "--curves secp384r1"), (1, "--curves secp384r1 --tls-max 1.2")]


def main() -> None:
    mixed: list[str] = []
    with Harness() as harness:
        harness.start(pinned("NGINX_IMAGE"), "backend", certs=False)
        for spec in IMAGES:
            host = f"capture-{spec.id}"
            env = {"PQTK_BACKEND": "backend:80", "PQTK_SERVICE": f"{spec.proxy}-service"}
            container = harness.start_proxy(spec.tag, host, env)
            for count, options in REQUESTS:
                script = (
                    f"i=0; while [ $i -lt {count} ]; do curl -sk -o /dev/null {options} "
                    f"https://{host}:8443/fixture; i=$((i+1)); done"
                )
                docker(
                    "run", "--rm", "--network", harness.network, harness.toolbox_image,
                    "sh", "-c", script,
                )  # fmt: skip
            time.sleep(3)
            lines = [line for line in container.stdout().splitlines() if line.startswith("{")]
            if len(lines) != 6:
                raise RuntimeError(f"{spec.id}: {len(lines)} lines, not 6")
            (OUT / f"{spec.name}.log").write_text("\n".join(lines) + "\n")
            mixed += lines
            print(f"{spec.name}: {len(lines)} lines")
    (OUT / "mixed.log").write_text("\n".join(mixed) + "\n")
    print(f"wrote {len(mixed)} lines to {OUT / 'mixed.log'}")


if __name__ == "__main__":
    main()
