"""One HTTPS request with httpx. Exit 0 only for an HTTP answer."""

import os
import ssl
import sys

import httpx

print(f"client: Python httpx {httpx.__version__}; tls: {ssl.OPENSSL_VERSION}")
try:
    context = ssl.create_default_context(cafile=os.environ["PQTK_CA_FILE"])
    url = os.environ["PQTK_URL"] + "/" + os.environ["PQTK_REQUEST_ID"]
    response = httpx.get(url, verify=context, timeout=15)
    print("http status:", response.status_code)
except Exception as error:
    print("error:", repr(error))
    sys.exit(1)
