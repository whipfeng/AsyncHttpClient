package io.netty.handler.proxy;

import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelPipeline;
import io.netty.handler.codec.trojan.DefaultTrojanRequest;
import io.netty.handler.codec.trojan.TrojanAddressType;
import io.netty.handler.codec.trojan.TrojanClientEncoder;
import io.netty.handler.codec.trojan.TrojanCommandType;
import io.netty.handler.logging.LogLevel;
import io.netty.handler.logging.LoggingHandler;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import io.netty.util.NetUtil;
import io.netty.util.internal.StringUtil;

import javax.net.ssl.SSLException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;

public class TrojanProxyHandler extends ProxyHandler {

    private static final String PROTOCOL = "trojan";
    private static final String AUTH_PASSWORD = "password";

    private static final SslContext SSL_CONTEXT;

    static {
        try {
            SSL_CONTEXT = SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE).build();
        } catch (SSLException e) {
            throw new Error("init ssl failed!");
        }
    }

    private final String password;

    private String encoderName;

    public TrojanProxyHandler(SocketAddress proxyAddress, String password) {
        super(proxyAddress);
        this.password = password;
    }

    @Override
    public String protocol() {
        return PROTOCOL;
    }

    @Override
    public String authScheme() {
        return AUTH_PASSWORD;
    }

    @Override
    protected void addCodec(ChannelHandlerContext ctx) {
        ChannelPipeline p = ctx.pipeline();
        String name = ctx.name();


        SslHandler sslHandler = SSL_CONTEXT.newHandler(ctx.channel().alloc());
        p.addBefore(name, null, sslHandler);

        String handlerName = p.context(sslHandler).name();
        encoderName = handlerName + ".encoder";
        //p.addBefore(name, null, new LoggingHandler(LogLevel.INFO));
        p.addBefore(name, encoderName, TrojanClientEncoder.DEFAULT);


    }

    @Override
    protected void removeEncoder(ChannelHandlerContext ctx) {
        ChannelPipeline p = ctx.pipeline();
        if (p.context(encoderName) != null) {
            p.remove(encoderName);
        }
    }

    @Override
    protected void removeDecoder(ChannelHandlerContext ctx) {
    }

    @Override
    protected Object newInitialMessage(ChannelHandlerContext ctx) throws Exception {
        InetSocketAddress raddr = destinationAddress();
        TrojanAddressType addrType;
        String rhost;
        if (raddr.isUnresolved()) {
            addrType = TrojanAddressType.DOMAIN;
            rhost = raddr.getHostString();
        } else {
            rhost = raddr.getAddress().getHostAddress();
            if (NetUtil.isValidIpV4Address(rhost)) {
                addrType = TrojanAddressType.IPv4;
            } else if (NetUtil.isValidIpV6Address(rhost)) {
                addrType = TrojanAddressType.IPv6;
            } else {
                throw new ProxyConnectException(
                        exceptionMessage("unknown address type: " + StringUtil.simpleClassName(rhost)));
            }
        }
        return new DefaultTrojanRequest(this.password, TrojanCommandType.CONNECT, addrType, rhost, raddr.getPort());
    }

    @Override
    protected boolean handleResponse(ChannelHandlerContext ctx, Object response) {
        return true;
    }
}
