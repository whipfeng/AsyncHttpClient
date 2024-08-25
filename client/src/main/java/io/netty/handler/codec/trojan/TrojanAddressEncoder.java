package io.netty.handler.codec.trojan;

import io.netty.buffer.ByteBuf;
import io.netty.handler.codec.EncoderException;
import io.netty.util.CharsetUtil;
import io.netty.util.NetUtil;

public interface TrojanAddressEncoder {
    
    TrojanAddressEncoder DEFAULT = (addrType, addrValue, out) -> {
        final byte typeVal = addrType.byteValue();
        if (typeVal == TrojanAddressType.IPv4.byteValue()) {
            if (addrValue != null) {
                out.writeBytes(NetUtil.createByteArrayFromIpAddressString(addrValue));
            } else {
                out.writeInt(0);
            }
        } else if (typeVal == TrojanAddressType.DOMAIN.byteValue()) {
            if (addrValue != null) {
                out.writeByte(addrValue.length());
                out.writeCharSequence(addrValue, CharsetUtil.US_ASCII);
            } else {
                out.writeByte(0);
            }
        } else if (typeVal == TrojanAddressType.IPv6.byteValue()) {
            if (addrValue != null) {
                out.writeBytes(NetUtil.createByteArrayFromIpAddressString(addrValue));
            } else {
                out.writeLong(0);
                out.writeLong(0);
            }
        } else {
            throw new EncoderException("unsupported addrType: " + (addrType.byteValue() & 0xFF));
        }
    };

    /**
     * Encodes a Trojan address.
     *
     * @param addrType the type of the address
     * @param addrValue the string representation of the address
     * @param out the output buffer where the encoded Trojan address field will be written to
     */
    void encodeAddress(TrojanAddressType addrType, String addrValue, ByteBuf out) throws Exception;
}
