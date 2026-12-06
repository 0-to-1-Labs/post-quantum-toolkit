"""One gRPC call with grpcio. Exit 0 only when the server gave an answer over HTTP/2.

The server of the harness is a proxy in front of a plain web server, not a gRPC service.
So the call ends with a gRPC error status that comes from an HTTP answer. That is the
proof that the TLS handshake and HTTP/2 worked; the server log has the request path.
"""

import os
import sys

import grpc

print(f"client: Python grpcio {grpc.__version__}; tls: BoringSSL (inside grpcio)")
try:
    target = os.environ["PQTK_URL"].removeprefix("https://")
    with open(os.environ["PQTK_CA_FILE"], "rb") as file:
        credentials = grpc.ssl_channel_credentials(root_certificates=file.read())
    with grpc.secure_channel(target, credentials) as channel:
        call = channel.unary_unary(
            "/" + os.environ["PQTK_REQUEST_ID"],
            request_serializer=lambda message: message,
            response_deserializer=lambda message: message,
        )
        try:
            call(b"", timeout=15)
            print("http status: none (the call gave an answer)")
        except grpc.RpcError as answer:
            # UNAVAILABLE and DEADLINE_EXCEEDED: no connection. Each other status comes
            # from an answer of the server.
            if answer.code() in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED):
                raise
            print("http status: none; gRPC status", answer.code().name)
except Exception as error:
    detail = error.details() if isinstance(error, grpc.RpcError) else repr(error)
    print("error:", " ".join(str(detail).split())[:300])
    sys.exit(1)
