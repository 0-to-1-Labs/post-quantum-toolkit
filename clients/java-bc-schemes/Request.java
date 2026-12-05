// One HTTPS request with the JDK HttpClient. Exit 0 only when the server gave an HTTP answer.
import java.io.FileInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

public class Request {
    public static void main(String[] args) {
        System.out.println("client: Java HttpClient " + Runtime.version() + "; tls: Bouncy Castle JSSE 1.87, signature schemes set");
        try {
            java.security.Security.insertProviderAt(new org.bouncycastle.jce.provider.BouncyCastleProvider(), 1);
            java.security.Security.insertProviderAt(new org.bouncycastle.jsse.provider.BouncyCastleJsseProvider(), 2);
            KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
            store.load(null, null);
            int index = 0;
            try (FileInputStream in = new FileInputStream(System.getenv("PQTK_CA_FILE"))) {
                for (Certificate cert : CertificateFactory.getInstance("X.509", "BC").generateCertificates(in)) {
                    store.setCertificateEntry("root" + index++, cert);
                }
            }
            TrustManagerFactory trust = TrustManagerFactory.getInstance("PKIX", "BCJSSE");
            trust.init(store);
            SSLContext context = SSLContext.getInstance("TLSv1.3", "BCJSSE");
            context.init(null, trust.getTrustManagers(), null);
            HttpClient client = HttpClient.newBuilder().sslContext(context)
                    .connectTimeout(Duration.ofSeconds(15)).build();
            HttpRequest request = HttpRequest.newBuilder(
                    URI.create(System.getenv("PQTK_URL") + "/" + System.getenv("PQTK_REQUEST_ID")))
                    .timeout(Duration.ofSeconds(15)).build();
            HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
            System.out.println("http status: " + response.statusCode());
        } catch (Throwable error) {
            Throwable cause = error;
            while (cause.getCause() != null) {
                cause = cause.getCause();
            }
            System.out.println("error: " + error + " / cause: " + cause);
            System.exit(1);
        }
    }
}
