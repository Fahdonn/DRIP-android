/*
 * Copyright (C) 2019 Intel Corporation
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */
package org.securedroneid.android.log;

import org.securedroneid.android.Constants;
import org.securedroneid.android.bluetooth.SecureDroneIdParser;

import java.util.ArrayList;
import java.util.Collections;

public class LogMessageEntry {

    private static final String DELIM = Constants.DELIM;
    private static final String DELIM_BASIC_ID = DELIM + DELIM + DELIM;
    private static final String DELIM_LOCATION = DELIM + DELIM + DELIM + DELIM + DELIM + DELIM +
                                                 DELIM + DELIM + DELIM + DELIM + DELIM + DELIM +
                                                 DELIM + DELIM + DELIM + DELIM + DELIM + DELIM +
                                                 DELIM;
    private static final String DELIM_AUTHENTICATION = DELIM + DELIM + DELIM + DELIM + DELIM +
                                                       DELIM;
    private static final String DELIM_SELF_ID = DELIM + DELIM;
    private static final String DELIM_SYSTEM = DELIM + DELIM + DELIM + DELIM + DELIM + DELIM +
                                               DELIM + DELIM + DELIM + DELIM + DELIM + DELIM;
    private static final String DELIM_OPERATOR = DELIM + DELIM;

    @SuppressWarnings("rawtypes")
    private final ArrayList<SecureDroneIdParser.Message> messages;

    private int msgVersion = 0;
    public int getMsgVersion() { return msgVersion; }
    public void setMsgVersion(int msgVersion) { this.msgVersion = msgVersion; }

    public LogMessageEntry() { this.messages = new ArrayList<>(); }

    public void add(SecureDroneIdParser.Message<?> message) { messages.add(message); }

    @SuppressWarnings("unchecked")
    public StringBuilder getMessageLogEntry() {
        if (messages.size() == 0)
            return null;

        Collections.sort(messages);

        StringBuilder entry = new StringBuilder();
        int i = 0;

        for (int j = 0; j < 2; j++) {
            if (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.BASIC_ID) {
                SecureDroneIdParser.Message<SecureDroneIdParser.BasicId> message =
                        (SecureDroneIdParser.Message<SecureDroneIdParser.BasicId>) messages.get(i);
                entry.append(message.payload.toCsvString());
                i++;
            } else {
                entry.append(DELIM_BASIC_ID);
            }
        }
        // Only two Basic ID messages are logged from message packs. Skip additional messages
        while (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.BASIC_ID)
            i++;

        if (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.LOCATION) {
            SecureDroneIdParser.Message<SecureDroneIdParser.Location> message =
                    (SecureDroneIdParser.Message<SecureDroneIdParser.Location>) messages.get(i);
            entry.append(message.payload.toCsvString());
            i++;
        } else {
            entry.append(DELIM_LOCATION);
        }
        while (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.LOCATION)
            i++;

        // Skip all authentication messages. They are added at the end
        while (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.AUTH)
            i++;

        if (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.SELFID) {
            SecureDroneIdParser.Message<SecureDroneIdParser.SelfID> message =
                    (SecureDroneIdParser.Message<SecureDroneIdParser.SelfID>) messages.get(i);
            entry.append(message.payload.toCsvString());
            i++;
        } else {
            entry.append(DELIM_SELF_ID);
        }
        while (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.SELFID)
            i++;

        if (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.SYSTEM) {
            SecureDroneIdParser.Message<SecureDroneIdParser.SystemMsg> message =
                    (SecureDroneIdParser.Message<SecureDroneIdParser.SystemMsg>) messages.get(i);
            entry.append(message.payload.toCsvString());
            i++;
        } else {
            entry.append(DELIM_SYSTEM);
        }
        while (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.SYSTEM)
            i++;

        if (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.OPERATOR_ID) {
            SecureDroneIdParser.Message<SecureDroneIdParser.OperatorID> message =
                    (SecureDroneIdParser.Message<SecureDroneIdParser.OperatorID>) messages.get(i);
            entry.append(message.payload.toCsvString());
        } else {
            entry.append(DELIM_OPERATOR);
        }

        // Add the authentication data at the end. It is often not present but adds a lot of columns
        // in the log file, which can make it hard to find the self ID, System and Operator ID data
        i = 0;
        while (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.BASIC_ID)
            i++;
        while (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.LOCATION)
            i++;
        for (int j = 0; j < Constants.MAX_AUTH_DATA_PAGES; j++) {
            if (i < messages.size() && messages.get(i).header.type == SecureDroneIdParser.Type.AUTH) {
                SecureDroneIdParser.Message<SecureDroneIdParser.Authentication> message =
                        (SecureDroneIdParser.Message<SecureDroneIdParser.Authentication>) messages.get(i);
                if (message.payload.getAuthDataPage() == j) {
                    entry.append(message.payload.toCsvString());
                    i++;
                } else {
                    entry.append(DELIM_AUTHENTICATION);
                }
            } else {
                entry.append(DELIM_AUTHENTICATION);
            }
        }

        return entry;
    }
}
