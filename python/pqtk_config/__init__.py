"""Config generator: a TLS config fragment for a server, a version, and a profile.

Library use::

    from pqtk_config import generate
    fragment = generate("nginx", "1.31.10", "openssl", "3.5.9", "compat")
    print(fragment.text)
"""

from pqtk_config.core import Fragment, Refusal, generate

__all__ = ["Fragment", "Refusal", "generate"]
__version__ = "0.1.0"
