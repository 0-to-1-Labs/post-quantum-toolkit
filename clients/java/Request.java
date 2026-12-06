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
        System.out.println("client: Java HttpClient " + Runtime.version() + "; tls: JSSE (the JDK provider)");
        try {
            if ("on".equals(System.getenv("PQTK_PQ"))) {
                // The PQ setting of the JDK provider: an explicit group list.
                System.setProperty("jdk.tls.namedGroups",
                        "X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024");
            }
            KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
            store.load(null, null);
            int index = 0;
            try (FileInputStream in = new FileInputStream(System.getenv("PQTK_CA_FILE"))) {
                for (Certificate cert : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                    store.setCertificateEntry("root" + index++, cert);
                }
            }
            TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trust.init(store);
            SSLContext context = SSLContext.getInstance("TLSv1.3");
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
