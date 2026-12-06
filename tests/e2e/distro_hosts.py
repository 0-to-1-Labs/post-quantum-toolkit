"""Start the test hosts of the distro remediation (specs/03): a stock nginx with TLS."""

from __future__ import annotations

from pqtk_harness import Container, Harness
from pqtk_harness.harness import docker
from pqtk_harness.versions import REPO_ROOT, pinned

# name -> (the pin of the base image, the container runtime of the host)
HOSTS = {
    "debian12": ("CLIENT_DEBIAN_12_IMAGE", "podman"),
    "ubuntu22": ("CLIENT_UBUNTU_2204_IMAGE", "podman"),
    "ubuntu24": ("SSH_HOST_UBUNTU24_IMAGE", "docker"),
}
CERT = "/etc/ssl/site/tls.crt"
KEY = "/etc/ssl/site/tls.key"
SITE = """\
server {
    listen 80;
    listen 443 ssl;
    ssl_certificate /etc/ssl/site/tls.crt;
    ssl_certificate_key /etc/ssl/site/tls.key;
    root /var/www/html;
    location /whoami {
        return 200 "old server; client $remote_addr; forwarded for $http_x_forwarded_for\\n";
    }
}
"""


def image(name: str, runtime: str | None = None) -> str:
    """Build the test host of one distribution. Return its tag."""
    pin, default = HOSTS[name]
    runtime = runtime or default
    tag = f"pqtk-distro-host:dev-{name}" + ("" if runtime == default else f"-{runtime}")
    context = REPO_ROOT / "tools" / "distro-host"
    docker("build", "-q", "-f", str(context / "Dockerfile"), "--build-arg", f"BASE={pinned(pin)}",
           "--build-arg", f"RUNTIME={runtime}", "-t", tag, str(context), timeout=1800)  # fmt: skip
    return tag


def start(
    harness: Harness, name: str, alias: str | None = None, runtime: str | None = None
) -> Container:
    """Start one host: the stock nginx serves TLS on 443 with a certificate of this run."""
    alias = alias or name
    host = harness.start_ssh_host(
        image(name, runtime),
        alias,
        volumes=("/var/lib/containers", "/var/lib/docker", "/var/lib/containerd"),
    )
    host.exec(
        "sh", "-c",
        "set -e; umask 022; mkdir -p /etc/ssl/site; cd /etc/ssl/site;"
        " openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 2"
        f"  -subj '/CN={alias}' -addext 'subjectAltName=DNS:{alias}' -keyout tls.key -out tls.crt"
        "  2>/dev/null; chmod 600 tls.key;"
        f" cat > /etc/nginx/sites-enabled/default <<'END'\n{SITE}END\n"
        "systemctl restart nginx",
    )  # fmt: skip
    return host


def image_archive(harness: Harness, image_tag: str) -> tuple[str, str]:
    """Put `docker save` of an image into the work volume of the controller.

    Return the path of the archive there, and its SHA-256 checksum.
    """
    harness.ansible_shell("true")  # the work volume exists after the first command
    volume = f"pqtkt-{harness.run_id}-ansible"
    docker(
        "run", "--rm", "-v", f"{volume}:/work", "-v", "/var/run/docker.sock:/var/run/docker.sock",
        "docker:cli", "sh", "-c", f"docker save {image_tag} -o /work/frontend-image.tar",
        timeout=600,
    )  # fmt: skip
    checksum = harness.ansible_shell("sha256sum frontend-image.tar | cut -d' ' -f1").stdout.strip()
    return "/work/frontend-image.tar", checksum
