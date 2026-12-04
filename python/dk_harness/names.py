"""Every project name that a user can see. The ``dk`` prefix is a placeholder.

Change it here for the rename task (plan M6.6).
"""

PREFIX = "dk"
PROBE_BIN = f"{PREFIX}-probe"
PROBE_IMAGE = f"{PREFIX}-probe:dev"
NGINX_IMAGE = f"{PREFIX}-nginx:dev"
PQCSCAN_IMAGE = f"{PREFIX}-pqcscan:dev"
ENV_PREFIX = PREFIX.upper() + "_"
