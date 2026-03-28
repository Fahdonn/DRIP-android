package org.securedroneid.android.data;

import org.securedroneid.android.bluetooth.SecureDroneIdParser;

public class Wrapper extends MessageData{

    private SecureDroneIdParser.Type[] messageTypes;
    private int messageCount;
    public Wrapper(int messageCount) {
        super();
        this.messageCount = messageCount;
    }

    public void setMessageTypes(SecureDroneIdParser.Type[] messageTypes) {
        this.messageTypes = messageTypes;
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
