/*
 * Copyright (C) 2019 Intel Corporation
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */
package org.securedroneid.android.bluetooth;

import static org.securedroneid.android.bluetooth.SecureDroneIdParser.parseMessage;

import android.bluetooth.le.ScanResult;
import android.util.Log;

import org.securedroneid.android.Constants;
import org.securedroneid.android.data.AircraftObject;
import org.securedroneid.android.data.Connection;
import org.securedroneid.android.data.Identification;
import org.securedroneid.android.data.AuthenticationData;
import org.securedroneid.android.data.LocationData;
import org.securedroneid.android.data.SelfIdData;
import org.securedroneid.android.data.SystemData;
import org.securedroneid.android.data.OperatorIdData;
import org.securedroneid.android.data.Util;
import org.securedroneid.android.log.LogMessageEntry;

import java.util.Arrays;
import java.util.concurrent.ConcurrentHashMap;

public class SecureDroneIdDataManager {
    public final ConcurrentHashMap<Long, AircraftObject> aircraft = new ConcurrentHashMap<>();

    private static final String TAG = "SecureDroneIdDataManager";

    public android.location.Location receiverLocation;

    private final Callback callback;

    public static class Callback {
        public void onNewAircraft(AircraftObject object) {}
    }

    public SecureDroneIdDataManager(Callback callback) {
        this.callback = callback;
    }

    public ConcurrentHashMap<Long, AircraftObject> getAircraft() {
        return aircraft;
    }

    void receiveTestData(byte[] data) {
        LogMessageEntry logMessageEntry = new LogMessageEntry();
        SecureDroneIdParser.Message<?> message =
                SecureDroneIdParser.parseData(data, 6, 0, logMessageEntry, receiverLocation);
        if (message == null)
            return;
        receiveData(0, "0", 0, 0,
                message, logMessageEntry, "BT4");
    }

    void receiveDataBluetooth(byte[] data, ScanResult result, LogMessageEntry logMessageEntry,
                              String transportType) {
        String macAddress = result.getDevice().getAddress();
        String macAddressCleaned = macAddress.replace(":", "");
        long macAddressLong = Long.parseLong(macAddressCleaned,16);

        SecureDroneIdParser.Message<?> message =
                SecureDroneIdParser.parseData(data, 6, result.getTimestampNanos(), logMessageEntry, receiverLocation);
        if (message == null)
            return;
        receiveData(result.getTimestampNanos(), macAddress, macAddressLong, result.getRssi(),
                    message, logMessageEntry, transportType);
    }

    void receiveDataNaN(byte[] data, int peerHash, long timeNano, LogMessageEntry logMessageEntry,
                        String transportType) {
        SecureDroneIdParser.Message<?> message =
                SecureDroneIdParser.parseData(data, 1, timeNano, logMessageEntry, receiverLocation);
        if (message == null)
            return;
        receiveData(timeNano, "NaN ID: " + peerHash, peerHash, 0, message, logMessageEntry, transportType);
    }

    void receiveDataWiFiBeacon(byte[] data, String mac, long macLong, int rssi, long timeNano,
                               LogMessageEntry logMessageEntry, String transportType) {
        SecureDroneIdParser.Message<?> message =
                SecureDroneIdParser.parseData(data, 1, timeNano, logMessageEntry, receiverLocation);
        if (message == null)
            return;
        receiveData(timeNano, mac, macLong, rssi, message, logMessageEntry, transportType);
    }

    public SecureDroneIdParser.Type receiveVerifiedData(byte[] data, long timestamp, String macAddress, long macAddressLong, int rssi, String transportType) {
        Log.d(TAG,"Started receiving verified data (" + data.length + ")");
        LogMessageEntry logMessageEntry = new LogMessageEntry();
        SecureDroneIdParser.Message<?> message = parseMessage(data, 0, timestamp, logMessageEntry, receiverLocation, 0);
        if (message == null) {
            Log.e(TAG, "The message is null");
            return null;
        }
        message.isVerified = true;
        receiveData(timestamp, macAddress, macAddressLong, rssi,
                message, logMessageEntry, transportType);

        return message.header.type;
    }

    void receiveData(long timeNano, String macAddress, long macAddressLong, int rssi,
                     SecureDroneIdParser.Message<?> message, LogMessageEntry logMessageEntry, String transportType) {

        // Handle connection
        boolean newAircraft = false;
        AircraftObject ac = aircraft.get(macAddressLong);
        if (ac == null) {
            ac = createNewAircraft(macAddress, macAddressLong);
            newAircraft = true;
        }
        long currentTime = System.currentTimeMillis();
        ac.getConnection().msgDelta = currentTime - ac.getConnection().lastSeen;
        ac.getConnection().lastSeen = currentTime;
        ac.getConnection().rssi = rssi;
        ac.getConnection().transportType = transportType;
        ac.getConnection().setTimestamp(timeNano);
        ac.getConnection().setMsgVersion(message.header.version);
        ac.connection.setValue(ac.connection.getValue());

        if (newAircraft) {
            aircraft.put(macAddressLong, ac);
            callback.onNewAircraft(ac);
        }

        if (message.header.type == SecureDroneIdParser.Type.MESSAGE_PACK)
            handleMessagePack(ac, (SecureDroneIdParser.Message<SecureDroneIdParser.MessagePack>) message, timeNano, logMessageEntry, message.msgCounter);
        else
            handleMessages(ac, message);

        // Restore the msgVersion in case the messages embedded in the pack had a different value
        logMessageEntry.setMsgVersion(ac.getConnection().getMsgVersion());
    }

    @SuppressWarnings("unchecked")
    private void handleMessages(AircraftObject ac, SecureDroneIdParser.Message<?> message) {
        switch (message.header.type) {
            case BASIC_ID:
                handleBasicId(ac, (SecureDroneIdParser.Message<SecureDroneIdParser.BasicId>) message);
                break;
            case LOCATION:
                handleLocation(ac, (SecureDroneIdParser.Message<SecureDroneIdParser.Location>) message);
                break;
            case AUTH:
                handleAuthentication(ac, (SecureDroneIdParser.Message<SecureDroneIdParser.Authentication>) message);
                break;
            case SELFID:
                handleSelfID(ac, (SecureDroneIdParser.Message<SecureDroneIdParser.SelfID>) message);
                break;
            case SYSTEM:
                handleSystem(ac, (SecureDroneIdParser.Message<SecureDroneIdParser.SystemMsg>) message);
                break;
            case OPERATOR_ID:
                handleOperatorID(ac, (SecureDroneIdParser.Message<SecureDroneIdParser.OperatorID>) message);
                break;
        }
    }

    private AircraftObject createNewAircraft(String macAddress, long macAddressLong) {
        AircraftObject ac = new AircraftObject(macAddressLong);
        Connection connection = new Connection();
        connection.firstSeen = System.currentTimeMillis();
        connection.macAddress = macAddress;
        ac.connection.setValue(connection);

        ac.identification1.setValue(new Identification());
        ac.identification2.setValue(new Identification());
        ac.location.setValue(new LocationData());
        ac.authentication.setValue(new AuthenticationData());
        ac.selfid.setValue(new SelfIdData());
        ac.system.setValue(new SystemData());
        ac.operatorid.setValue(new OperatorIdData());
        return ac;
    }

    private void handleBasicId(AircraftObject ac, SecureDroneIdParser.Message<SecureDroneIdParser.BasicId> message) {
        SecureDroneIdParser.BasicId raw = message.payload;
        Identification data = new Identification();
        data.setMsgCounter(message.msgCounter);
        data.setTimestamp(message.timestamp);

        data.setUaType(raw.uaType);
        data.setIdType(raw.idType);
        data.setUasId(raw.uasId);

        if(message.isVerified) {
            Log.d(TAG, "Handling verified basic ID");
        }

        data.setVerified(message.isVerified);
        data.setHash(message.hash);

        // This implementation can receive up-to two different types of Basic ID messages
        // Find a free slot to store the current message in or overwrite old data of same type
        Identification id1 = ac.identification1.getValue();
        Identification id2 = ac.identification2.getValue();
        if (id1 == null || id2 == null)
            return;
        Identification.IdTypeEnum type1 = id1.getIdType();
        Identification.IdTypeEnum type2 = id2.getIdType();
        if (type1 == Identification.IdTypeEnum.None || type1 == data.getIdType()) {
            Log.d(TAG, "Setting identification 1");
            ac.identification1.postValue(data);
            ac.identification1.setValue(data);
        } else {
            if (type2 == Identification.IdTypeEnum.None || type2 == data.getIdType()) {
                ac.identification2.postValue(data);
                ac.identification2.setValue(data);
            } else {
                Log.i(TAG, "Discarded Basic ID message of type: " + data.getIdType().toString() +
                        ". Already have " + type1.toString() + " and " + type2.toString());
            }
        }
        if(data.getIdType() ==  Identification.IdTypeEnum.Specific_Session_ID) {
            ac.dnsLookup(data);
        }
    }

    private void handleLocation(AircraftObject ac, SecureDroneIdParser.Message<SecureDroneIdParser.Location> message) {
        SecureDroneIdParser.Location raw = message.payload;
        LocationData data = new LocationData();
        data.setMsgCounter(message.msgCounter);
        data.setTimestamp(message.timestamp);

        data.setStatus(raw.status);
        data.setHeightType(raw.heightType);
        data.setDirection(raw.getDirection());
        data.setSpeedHorizontal(raw.getSpeedHori());
        data.setSpeedVertical(raw.getSpeedVert());
        data.setLatitude(raw.getLatitude());
        data.setLongitude(raw.getLongitude());
        data.setAltitudePressure(raw.getAltitudePressure());
        data.setAltitudeGeodetic(raw.getAltitudeGeodetic());
        data.setHeight(raw.getHeight());
        data.setHorizontalAccuracy(raw.horizontalAccuracy);
        data.setVerticalAccuracy(raw.verticalAccuracy);
        data.setBaroAccuracy(raw.baroAccuracy);
        data.setSpeedAccuracy(raw.speedAccuracy);
        data.setLocationTimestamp(raw.timestamp);
        data.setTimeAccuracy(raw.getTimeAccuracy());
        data.setDistance(raw.distance);
        data.setVerified(message.isVerified);
        data.setHash(message.hash);
        ac.location.setValue(data);
    }

    private void handleAuthentication(AircraftObject ac, SecureDroneIdParser.Message<SecureDroneIdParser.Authentication> message) {
        SecureDroneIdParser.Authentication raw = message.payload;
        AuthenticationData data = new AuthenticationData();
        data.setMsgCounter(message.msgCounter);
        data.setTimestamp(message.timestamp);

        data.setVerified(message.isVerified);

        data.setAuthType(raw.authType);
        data.setAuthDataPage(raw.authDataPage);
        if (raw.authDataPage == 0) {
            data.setAuthLastPageIndex(raw.authLastPageIndex);
            data.setAuthLength(raw.authLength);
            data.setAuthTimestamp(raw.authTimestamp);
        }
        data.setAuthData(raw.authData);
        ac.authentication.setValue(ac.combineAuthentication(data, this));
    }

    private void handleSelfID(AircraftObject ac, SecureDroneIdParser.Message<SecureDroneIdParser.SelfID> message) {
        SecureDroneIdParser.SelfID raw = message.payload;
        SelfIdData data = new SelfIdData();
        data.setMsgCounter(message.msgCounter);
        data.setTimestamp(message.timestamp);

        data.setDescriptionType(raw.descriptionType);
        data.setOperationDescription(raw.operationDescription);
        data.setVerified(message.isVerified);
        data.setHash(message.hash);
        ac.selfid.setValue(data);
    }

    private void handleSystem(AircraftObject ac, SecureDroneIdParser.Message<SecureDroneIdParser.SystemMsg> message) {
        SecureDroneIdParser.SystemMsg raw = message.payload;
        SystemData data = new SystemData();
        data.setMsgCounter(message.msgCounter);
        data.setTimestamp(message.timestamp);

        data.setOperatorLocationType(raw.operatorLocationType);
        data.setClassificationType(raw.classificationType);
        data.setOperatorLatitude(raw.getLatitude());
        data.setOperatorLongitude(raw.getLongitude());
        data.setAreaCount(raw.areaCount);
        data.setAreaRadius(raw.getAreaRadius());
        data.setAreaCeiling(raw.getAreaCeiling());
        data.setAreaFloor(raw.getAreaFloor());
        data.setCategory(raw.category);
        data.setClassValue(raw.classValue);
        data.setOperatorAltitudeGeo(raw.getOperatorAltitudeGeo());
        data.setSystemTimestamp(raw.systemTimestamp);
        data.setVerified(message.isVerified);
        data.setHash(message.hash);
        ac.system.setValue(data);
    }

    private void handleOperatorID(AircraftObject ac, SecureDroneIdParser.Message<SecureDroneIdParser.OperatorID> message) {
        SecureDroneIdParser.OperatorID raw = message.payload;
        OperatorIdData data = new OperatorIdData();
        data.setMsgCounter(message.msgCounter);
        data.setTimestamp(message.timestamp);

        data.setOperatorIdType(raw.operatorIdType);
        data.setOperatorId(raw.operatorId);
        data.setVerified(message.isVerified);
        data.setHash(message.hash);
        ac.operatorid.setValue(data);
    }

    private void handleMessagePack(AircraftObject ac, SecureDroneIdParser.Message<SecureDroneIdParser.MessagePack> message,
                                   long timestamp, LogMessageEntry logMessageEntry, int msgCounter) {
        SecureDroneIdParser.MessagePack raw = message.payload;
        if (raw == null)
            return;

        if (raw.messageSize != Constants.MAX_MESSAGE_SIZE ||
            raw.messagesInPack <= 0 ||
            raw.messagesInPack > Constants.MAX_MESSAGES_IN_PACK)
            return;

        byte[][] subHashes = new byte[raw.messagesInPack][];
        for (int i = 0; i < raw.messagesInPack; i++) {
            int offset = i*raw.messageSize;
            byte[] data = Arrays.copyOfRange(raw.messages, offset, offset + raw.messageSize);
            SecureDroneIdParser.Message<?> subMessage =
                    SecureDroneIdParser.parseMessage(data, 0, timestamp, logMessageEntry, receiverLocation, msgCounter);
            if (subMessage == null)
                return;

            subHashes[i] = subMessage.hash;
            handleMessages(ac, subMessage);
        }
        // A manifest referencing this pack's hash verifies all of its messages
        ac.packHashes.put(Util.hex(message.hash), subHashes);
    }
}
