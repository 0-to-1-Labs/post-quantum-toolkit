"""One HTTPS page load with a headless browser of Playwright. Exit 0 only for an HTTP answer.

The browser does not get the CA file: `ignore_https_errors` accepts the test certificate.
The question of this client is the key exchange, and the server log answers it.
"""

import os
import sys

from playwright.sync_api import sync_playwright

NAME = sys.argv[1]
with sync_playwright() as playwright:
    browser = getattr(playwright, NAME).launch()
    print(f"client: Playwright {NAME} {browser.version}; tls: the library of the browser")
    try:
        page = browser.new_context(ignore_https_errors=True).new_page()
        url = os.environ["PQTK_URL"] + "/" + os.environ["PQTK_REQUEST_ID"]
        response = page.goto(url, timeout=20000)
        print("http status:", response.status if response else "none")
        code = 0 if response else 1
    except Exception as error:
        print("error:", str(error).splitlines()[0])
        code = 1
    browser.close()
sys.exit(code)
