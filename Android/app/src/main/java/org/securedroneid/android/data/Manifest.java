package org.securedroneid.android.data;

import org.securedroneid.android.bluetooth.SecureDroneIdParser;

public class Manifest extends MessageData{

    private int messageCount;
    private SecureDroneIdParser.Type[] messageTypes;

    public Manifest() {
        super();
    }

    public void setMessageTypes(SecureDroneIdParser.Type[] messageTypes) {
        this.messageTypes = messageTypes;
        this.messageCount = messageTypes.length;
    }

    public SecureDroneIdParser.Type[] getMessageTypes() {
        return messageTypes;
    }
    public String getMessageTypesAsString() {
        StringBuilder sb = new StringBuilder();
        String loopDelim = "";
        for(SecureDroneIdParser.Type type : messageTypes) {
            sb.append(loopDelim);
            sb.append(type.name());
            loopDelim = ", ";
        }
        return sb.toString();
    }

    public int getMessageCount() { return messageCount; }

}
