package io.netty.handler.codec.trojan;

import io.netty.handler.codec.socksx.AbstractSocksMessage;
import io.netty.handler.codec.socksx.SocksVersion;

public abstract class AbstractTrojanMessage extends AbstractSocksMessage implements TrojanMessage {
    @Override
    public final SocksVersion version() {
        return SocksVersion.UNKNOWN;
    }
}
