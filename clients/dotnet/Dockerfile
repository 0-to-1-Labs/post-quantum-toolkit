# One client of the compatibility harness (specs/05-client-compat-harness.md).
# The base image pin equals images/_shared/versions.env; a unit test checks that.
# .NET HttpClient on the official SDK image. On Linux, .NET uses the OpenSSL of the image.

ARG DOTNET_10_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0@sha256:cf3f65c82e25016f002204a1940137934f5a368b4fa7084b6b744b08a4832eff

FROM ${DOTNET_10_IMAGE}
WORKDIR /client
COPY Program.cs client.csproj ./
RUN dotnet build -c Release -o /client/out -p:UseAppHost=false \
    && rm -rf obj
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    HOME=/tmp
USER 65534:65534
ENTRYPOINT ["dotnet", "/client/out/client.dll"]
