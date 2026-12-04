"""Every project name that a user can see. The ``dk`` prefix is a placeholder.

Change it here for the rename task (plan M6.6).
"""

PREFIX = "dk"
PROBE_BIN = f"{PREFIX}-probe"
PROBE_IMAGE = f"{PREFIX}-probe:dev"
NGINX_IMAGE = f"{PREFIX}-nginx:dev"
PQCSCAN_IMAGE = f"{PREFIX}-pqcscan:dev"
ENV_PREFIX = PREFIX.upper() + "_"


def image_name(proxy: str) -> str:
    """The image name of one proxy, for example ``dk-nginx``."""
    return f"{PREFIX}-{proxy}"


def image_tag(proxy: str, variant: str = "") -> str:
    """The local test tag of one proxy image. ``variant`` names the other release line."""
    return f"{image_name(proxy)}:dev" + (f"-{variant}" if variant else "")
