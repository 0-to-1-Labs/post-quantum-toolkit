// One HTTPS request with HttpClient of .NET. Exit 0 only for an HTTP answer.
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

Console.WriteLine($"client: .NET HttpClient {Environment.Version}; tls: {TlsLibrary()}");
try
{
    var roots = new X509Certificate2Collection();
    roots.ImportFromPemFile(Environment.GetEnvironmentVariable("PQTK_CA_FILE")!);
    var handler = new SocketsHttpHandler();
    // Trust only the certificates of the CA file.
    // The chain of the callback holds the certificates that the server sent.
    handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, sent, _) =>
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(roots);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (sent is not null)
        {
            foreach (var element in sent.ChainElements)
            {
                chain.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
        }
        return certificate is not null && chain.Build(new X509Certificate2(certificate));
    };
    using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
    var url = Environment.GetEnvironmentVariable("PQTK_URL") + "/"
        + Environment.GetEnvironmentVariable("PQTK_REQUEST_ID");
    using var response = await client.GetAsync(url);
    Console.WriteLine($"http status: {(int)response.StatusCode}");
    return 0;
}
catch (Exception error)
{
    var cause = error;
    while (cause.InnerException is not null) cause = cause.InnerException;
    Console.WriteLine($"error: {error.GetType().Name}: {cause.Message}");
    return 1;
}

// .NET on Linux loads the OpenSSL of the system. Its version comes from the library.
static string TlsLibrary()
{
    try { return Marshal.PtrToStringAnsi(OpenSSL_version(0)) ?? "OpenSSL"; }
    catch (Exception) { return "the OpenSSL of the base image"; }
}

[DllImport("libssl.so.3", EntryPoint = "OpenSSL_version")]
static extern IntPtr OpenSSL_version(int type);
