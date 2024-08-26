package io.netty.handler.codec.trojan;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufUtil;
import io.netty.channel.ChannelHandler.Sharable;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.MessageToByteEncoder;
import io.netty.util.internal.ObjectUtil;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

@Sharable
public class TrojanClientEncoder extends MessageToByteEncoder<TrojanRequest>  {

    public static final TrojanClientEncoder DEFAULT = new TrojanClientEncoder();

    private final TrojanAddressEncoder addressEncoder;

    /**
     * Creates a new instance with the default {@link TrojanAddressEncoder}.
     */
    protected TrojanClientEncoder() {
        this(TrojanAddressEncoder.DEFAULT);
    }

    /**
     * Creates a new instance with the specified {@link TrojanAddressEncoder}.
     */
    public TrojanClientEncoder(TrojanAddressEncoder addressEncoder) {
        this.addressEncoder = ObjectUtil.checkNotNull(addressEncoder, "addressEncoder");
    }

    /**
     * Returns the {@link TrojanAddressEncoder} of this encoder.
     */
    protected final TrojanAddressEncoder addressEncoder() {
        return addressEncoder;
    }

    @Override
    protected void encode(ChannelHandlerContext ctx, TrojanRequest msg, ByteBuf out) throws Exception {
        final String password = sha224Hex(msg.password());
        ByteBufUtil.writeAscii(out, password);
        out.writeByte(0X0D);
        out.writeByte(0X0A);

        out.writeByte(msg.type().byteValue());
        final TrojanAddressType dstAddrType = msg.dstAddrType();
        out.writeByte(dstAddrType.byteValue());
        addressEncoder.encodeAddress(dstAddrType, msg.dstAddr(), out);
        out.writeShort(msg.dstPort());
        out.writeByte(0X0D);
        out.writeByte(0X0A);

        ctx.executor().execute(() -> ctx.fireChannelRead(new DefaultTrojanResponse()));
    }

    private static String sha224Hex(String input) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-224");
        byte[] bts = md.digest(input.getBytes());
        BigInteger no = new BigInteger(1, bts);
        StringBuilder hex = new StringBuilder(no.toString(16));
        while (hex.length() < 32) {
            hex.insert(0, "0");
        }
        return hex.toString();
    }
}
