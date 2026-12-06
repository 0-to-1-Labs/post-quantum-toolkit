// One HTTPS request with Netty and netty-tcnative (BoringSSL). Exit 0 only for an HTTP answer.
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http.DefaultFullHttpRequest;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpClientCodec;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.ssl.OpenSsl;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProvider;
import io.netty.util.Version;
import java.io.File;
import java.net.URI;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

public class Request {
    public static void main(String[] args) {
        String netty = Version.identify().values().iterator().next().artifactVersion();
        System.out.println("client: Java Netty " + netty + " on JDK " + Runtime.version()
                + "; tls: " + (OpenSsl.isAvailable() ? OpenSsl.versionString() : "netty-tcnative is not available"));
        EventLoopGroup group = new NioEventLoopGroup(1);
        int code = 1;
        try {
            URI uri = URI.create(System.getenv("PQTK_URL") + "/" + System.getenv("PQTK_REQUEST_ID"));
            SslContext context = SslContextBuilder.forClient().sslProvider(SslProvider.OPENSSL)
                    .trustManager(new File(System.getenv("PQTK_CA_FILE"))).build();
            CompletableFuture<Integer> status = new CompletableFuture<>();
            Bootstrap bootstrap = new Bootstrap().group(group).channel(NioSocketChannel.class)
                    .handler(new ChannelInitializer<Channel>() {
                        @Override
                        protected void initChannel(Channel channel) {
                            channel.pipeline().addLast(context.newHandler(channel.alloc(), uri.getHost(), uri.getPort()));
                            channel.pipeline().addLast(new HttpClientCodec());
                            channel.pipeline().addLast(new HttpObjectAggregator(1 << 20));
                            channel.pipeline().addLast(new SimpleChannelInboundHandler<FullHttpResponse>() {
                                @Override
                                protected void channelRead0(ChannelHandlerContext ctx, FullHttpResponse response) {
                                    status.complete(response.status().code());
                                    ctx.close();
                                }

                                @Override
                                public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
                                    status.completeExceptionally(cause);
                                    ctx.close();
                                }
                            });
                        }
                    });
            Channel channel = bootstrap.connect(uri.getHost(), uri.getPort()).sync().channel();
            DefaultFullHttpRequest request = new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, uri.getRawPath());
            request.headers().set(HttpHeaderNames.HOST, uri.getHost());
            request.headers().set(HttpHeaderNames.CONNECTION, "close");
            channel.writeAndFlush(request);
            System.out.println("http status: " + status.get(15, TimeUnit.SECONDS));
            code = 0;
        } catch (Throwable error) {
            Throwable cause = error;
            while (cause.getCause() != null) {
                cause = cause.getCause();
            }
            System.out.println("error: " + cause);
        } finally {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS);
        }
        System.exit(code);
    }
}
