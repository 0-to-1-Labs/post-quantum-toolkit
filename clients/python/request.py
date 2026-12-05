"""One HTTPS request with the Python standard library. Exit 0 only for an HTTP answer."""

import os
import ssl
import sys
import urllib.error
import urllib.request

print(f"client: Python urllib {sys.version.split()[0]}; tls: {ssl.OPENSSL_VERSION}")
try:
    context = ssl.create_default_context(cafile=os.environ["PQTK_CA_FILE"])
    url = os.environ["PQTK_URL"] + "/" + os.environ["PQTK_REQUEST_ID"]
    try:
        with urllib.request.urlopen(url, context=context, timeout=15) as response:  # noqa: S310
            print("http status:", response.status)
    except urllib.error.HTTPError as answer:
        # An HTTP error status is an answer: the handshake worked.
        print("http status:", answer.code)
except Exception as error:
    print("error:", repr(error))
    sys.exit(1)
