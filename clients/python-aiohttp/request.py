"""One HTTPS request with aiohttp. Exit 0 only for an HTTP answer."""

import asyncio
import os
import ssl
import sys

import aiohttp

print(f"client: Python aiohttp {aiohttp.__version__}; tls: {ssl.OPENSSL_VERSION}")


async def main() -> int:
    context = ssl.create_default_context(cafile=os.environ["PQTK_CA_FILE"])
    url = os.environ["PQTK_URL"] + "/" + os.environ["PQTK_REQUEST_ID"]
    timeout = aiohttp.ClientTimeout(total=15)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.get(url, ssl=context) as response:
            return response.status


try:
    print("http status:", asyncio.run(main()))
except Exception as error:
    print("error:", repr(error))
    sys.exit(1)
