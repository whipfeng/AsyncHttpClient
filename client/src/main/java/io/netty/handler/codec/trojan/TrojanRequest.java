package io.netty.handler.codec.trojan;

public interface TrojanRequest extends TrojanMessage {

    String password();

    /**
     * Returns the type of this request.
     */
    TrojanCommandType type();

    /**
     * Returns the type of the {@code DST.ADDR} field of this request.
     */
    TrojanAddressType dstAddrType();

    /**
     * Returns the {@code DST.ADDR} field of this request.
     */
    String dstAddr();

    /**
     * Returns the {@code DST.PORT} field of this request.
     */
    int dstPort();
}
