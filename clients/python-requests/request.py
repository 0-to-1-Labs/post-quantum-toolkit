"""One HTTPS request with requests. Exit 0 only for an HTTP answer."""

import os
import ssl
import sys

import requests

print(f"client: Python requests {requests.__version__}; tls: {ssl.OPENSSL_VERSION}")
try:
    url = os.environ["PQTK_URL"] + "/" + os.environ["PQTK_REQUEST_ID"]
    response = requests.get(url, verify=os.environ["PQTK_CA_FILE"], timeout=15)
    print("http status:", response.status_code)
except Exception as error:
    print("error:", repr(error))
    sys.exit(1)
