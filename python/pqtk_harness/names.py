"""Every project name that a user can see. The prefix is ``pqtk``: Post Quantum Toolkit.

One place holds the prefix, so a new name needs one change.
"""

PREFIX = "pqtk"
PROBE_BIN = f"{PREFIX}-probe"
PROBE_IMAGE = f"{PREFIX}-probe:dev"
NGINX_IMAGE = f"{PREFIX}-nginx:dev"
PQCSCAN_IMAGE = f"{PREFIX}-pqcscan:dev"
OPENSSH_PQ_IMAGE = f"{PREFIX}-openssh-pq:dev"
MONITOR_IMAGE = f"{PREFIX}-monitor:dev"
ANSIBLE_IMAGE = f"{PREFIX}-ansible:dev"
SSH_HOST_IMAGE = f"{PREFIX}-ssh-host:dev"
MONITOR_BIN = f"{PREFIX}-monitor"
ENV_PREFIX = PREFIX.upper() + "_"


def image_name(proxy: str) -> str:
    """The image name of one proxy, for example ``pqtk-nginx``."""
    return f"{PREFIX}-{proxy}"


def image_tag(proxy: str, variant: str = "") -> str:
    """The local test tag of one proxy image. ``variant`` names the release line or the variant."""
    return f"{image_name(proxy)}:dev" + (f"-{variant}" if variant else "")
