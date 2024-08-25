package io.netty.handler.codec.trojan;

import io.netty.util.internal.ObjectUtil;

public class TrojanCommandType implements Comparable<TrojanCommandType> {

    public static final TrojanCommandType CONNECT = new TrojanCommandType(0x01, "CONNECT");
    public static final TrojanCommandType UDP_ASSOCIATE = new TrojanCommandType(0x03, "UDP_ASSOCIATE");

    public static TrojanCommandType valueOf(byte b) {
        switch (b) {
            case 0x01:
                return CONNECT;
            case 0x03:
                return UDP_ASSOCIATE;
        }

        return new TrojanCommandType(b);
    }

    private final byte byteValue;
    private final String name;
    private String text;

    public TrojanCommandType(int byteValue) {
        this(byteValue, "UNKNOWN");
    }

    public TrojanCommandType(int byteValue, String name) {
        this.name = ObjectUtil.checkNotNull(name, "name");
        this.byteValue = (byte) byteValue;
    }

    public byte byteValue() {
        return byteValue;
    }

    @Override
    public int hashCode() {
        return byteValue;
    }

    @Override
    public boolean equals(Object obj) {
        if (!(obj instanceof TrojanCommandType)) {
            return false;
        }

        return byteValue == ((TrojanCommandType) obj).byteValue;
    }

    @Override
    public int compareTo(TrojanCommandType o) {
        return byteValue - o.byteValue;
    }

    @Override
    public String toString() {
        String text = this.text;
        if (text == null) {
            this.text = text = name + '(' + (byteValue & 0xFF) + ')';
        }
        return text;
    }
}
