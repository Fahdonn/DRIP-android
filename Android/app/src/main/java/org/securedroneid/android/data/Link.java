package org.securedroneid.android.data;

public class Link extends MessageData{

    private byte[] publicKey;

    public Link() {
        super();
    }

    public void setPublicKey(byte[] publicKey) {
        this.publicKey = publicKey;
    }

    public byte[] getPublicKey() {
        return publicKey;
    }

    public String getPublicKeyAsString() {
        if (publicKey == null) return "N/A";
        StringBuilder sb = new StringBuilder();
        for (byte b : publicKey) {
            sb.append(String.format("%02X ", b));
        }
        return sb.toString().trim();
    }
}