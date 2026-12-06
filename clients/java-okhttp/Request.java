// One HTTPS request with OkHttp. Exit 0 only for an HTTP answer.
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import okhttp3.OkHttpClient;
import okhttp3.Response;

public class Request {
    public static void main(String[] args) {
        System.out.println("client: Java OkHttp " + okhttp3.OkHttp.VERSION + " on JDK " + Runtime.version()
                + "; tls: JSSE (the JDK provider)");
        try {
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
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, trust.getTrustManagers(), null);
            OkHttpClient client = new OkHttpClient.Builder()
                    .sslSocketFactory(context.getSocketFactory(), (X509TrustManager) trust.getTrustManagers()[0])
                    .callTimeout(Duration.ofSeconds(15)).build();
            okhttp3.Request request = new okhttp3.Request.Builder()
                    .url(System.getenv("PQTK_URL") + "/" + System.getenv("PQTK_REQUEST_ID")).build();
            try (Response response = client.newCall(request).execute()) {
                System.out.println("http status: " + response.code());
            }
            client.dispatcher().executorService().shutdown();
            client.connectionPool().evictAll();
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
