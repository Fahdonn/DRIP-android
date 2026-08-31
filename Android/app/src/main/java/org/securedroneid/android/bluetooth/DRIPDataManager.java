package org.securedroneid.android.bluetooth;

import static org.securedroneid.android.Constants.DET_SIZE;
import static org.securedroneid.android.Constants.HASH_SIZE;
import static org.securedroneid.android.Constants.SIGNATURE_SIZE;

import android.util.Log;

import org.bouncycastle.crypto.digests.CSHAKEDigest;
import org.bouncycastle.math.ec.rfc8032.Ed25519;
import org.securedroneid.android.Constants;
import org.securedroneid.android.data.AircraftObject;
import org.securedroneid.android.data.AuthenticationData;
import org.securedroneid.android.data.Connection;
import org.securedroneid.android.data.Identification;
import org.securedroneid.android.data.Link;
import org.securedroneid.android.data.LocationData;
import org.securedroneid.android.data.Manifest;
import org.securedroneid.android.data.OperatorIdData;
import org.securedroneid.android.data.SelfIdData;
import org.securedroneid.android.data.SystemData;
import org.securedroneid.android.data.Util;
import org.securedroneid.android.data.Wrapper;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;

public class DRIPDataManager {

    // Manifest/Link reassembly state is per-aircraft (fields on AircraftObject), not static,
    // so concurrent drones can no longer corrupt each other's verification.
    static String TAG = "DRIPDataManager";

    public enum SAMType {
        None(0),
        Link(1),
        Wrapper(2),
        Manifest(3),
        Frame(4);

        SAMType(int id) {
            this.id = id;
        }

        public final int id;

        public static SAMType fromId(int id) {
            if (id == None.id) {
                return None;
            } else if (id == Link.id) {
                return Link;
            } else if (id == Wrapper.id) {
                return Wrapper;
            } else if (id == Manifest.id) {
                return Manifest;
            } else if (id == Frame.id) {
                return Frame;
            } else {
                return null;
            }
        }
    }

    public static void handleSAMMessage(ByteBuffer SAMMessageData, AircraftObject ac,
                                        AuthenticationData auth,
                                        SecureDroneIdDataManager dataManager) {

        // Mandatory entry log
        Log.d(TAG, "▶ handleSAMMessage called, remaining bytes=" + SAMMessageData.remaining());

        if (SAMMessageData.remaining() == 0) {
            Log.e(TAG, "Empty SAM message — aborting");
            return;
        }

        byte type_int = SAMMessageData.get();
        Log.d(TAG, "  Received SAM type byte = " + type_int);

        SAMType type = SAMType.fromId(type_int);
        if (type == null) {
            Log.e(TAG, "Unknown SAM type (" + type_int + ") — check the transmitting drone");
            return;
        }

        Log.d(TAG, "  Identified SAM type : " + type.name());

        switch (type) {
            case Link:
                handleLink(SAMMessageData, auth, ac);
                break;
            case Wrapper:
            case Manifest:
                handleEndorsementStructure(SAMMessageData, type, ac, auth, dataManager);
                break;
            default:
                Log.w(TAG, "Unsupported SAM type : " + type.name());
        }
    }

    private static void recursivelyProcessingLinks(DRIPLinkObject verifiedLink,
                                                   AircraftObject ac,
                                                   AuthenticationData auth) {
        if (ac.isDET(verifiedLink.childDET)) {
            Log.d(TAG, "All link messages verified");
            Link link = new Link();
            link.setPublicKey(verifiedLink.childHI);
            link.setMsgCounter(auth.getMsgCounter());
            link.setTimestamp(auth.getTimestamp());
            ac.link.postValue(link);
            ac.setPublicKey(verifiedLink.childHI);
            return;
        }

        Iterator<DRIPLinkObject> iterator = ac.pendingLinks.iterator();
        while (iterator.hasNext()) {
            DRIPLinkObject pendingLink = iterator.next();
            if (Arrays.equals(pendingLink.parentDET, verifiedLink.childDET)) {
                pendingLink.verifySignature(verifiedLink.childHI);
                if (pendingLink.isVerified) {
                    iterator.remove();
                    recursivelyProcessingLinks(pendingLink, ac, auth);
                }
            }
        }
    }

    // ── handleLink avec logs ─────────────────────────────────────────────────────
    private static void handleLink(ByteBuffer linkData, AuthenticationData auth, AircraftObject ac) {
        Log.d(TAG, "  handleLink -> remaining bytes = " + linkData.remaining());

        DRIPLinkObject dripLinkObject = new DRIPLinkObject(linkData);

        Log.d(TAG, "  childDET = " + bytesToHex(dripLinkObject.childDET, 0, 16));
        Log.d(TAG, "  childHI  = " + bytesToHex(dripLinkObject.childHI,  0, 32));

        // The Link is endorsed (signed) by the parent HDA, not self-signed. Fetch the HDA's
        // DNSSEC-validated public key (async + cached) and verify the endorsement with it.
        byte[] hdaKey = ac.getVerifiedHdaKey(dripLinkObject.parentDET);
        if (hdaKey == null) {
            Log.d(TAG, "HDA key not resolved yet - deferring Link verification");
            return;
        }

        dripLinkObject.verifySignature(hdaKey);

        if (!dripLinkObject.isVerified) {
            Log.e(TAG, "Invalid Link signature - HDA endorsement did not verify");
            return;
        }
        Log.i(TAG, "Valid HDA-endorsed Link signature");

        if (!verifyDETHashLocal(dripLinkObject.childDET, dripLinkObject.childHI)) {
            Log.e(TAG, "Invalid DET hash - regenerate DET with cSHAKE128+HHIT");
            return;
        }
        Log.i(TAG, "Valid DET self-certification");

        ac.setPublicKey(dripLinkObject.childHI);
        recursivelyProcessingLinks(dripLinkObject, ac, auth);
    }

    // verifyDETHashLocal - RFC 9374 Section 3.5.2 ORCHID for HHITs:
    // cSHAKE128(prefix|HID|suite|HOST_ID, N="", S=Context ID), keep the low 64 bits.
    public static boolean verifyDETHashLocal(byte[] childDET, byte[] childHI) {
        try {
            if (childHI == null || childHI.length != 32) {
                Log.e(TAG, "Invalid public key: "
                        + (childHI == null ? "null" : childHI.length)
                        + " bytes (expected 32 - tampered DNS record?)");
                return false;
            }

            // RFC 9374: reject DETs that advertise a HHIT Suite other than EdDSA/cSHAKE128 (5).
            // The suite ID is the low byte of the upper64. We only implement suite 5, so any other
            // value is non-interoperable and must not be accepted as valid.
            if (childDET == null || childDET.length < DET_SIZE
                    || childDET[Constants.HHIT_SUITE_ID_OFFSET] != Constants.HHIT_SUITE_ID) {
                Log.e(TAG, "Unsupported HHIT Suite ID (expected 5 EdDSA/cSHAKE128): "
                        + (childDET == null ? "null"
                        : (childDET[Constants.HHIT_SUITE_ID_OFFSET] & 0xFF)));
                return false;
            }

            byte[] upper64 = new byte[8];
            System.arraycopy(childDET, 0, upper64, 0, 8);

            byte[] cShakeInput = new byte[40];
            System.arraycopy(upper64, 0, cShakeInput, 0,  8);
            System.arraycopy(childHI, 0, cShakeInput, 8, 32);

            // S is the 16-byte ORCHID Context ID (RFC 9374 Section 3), not "HHIT".
            CSHAKEDigest cShake = new CSHAKEDigest(128,
                    new byte[0], Constants.CONTEXT_ID);
            cShake.update(cShakeInput, 0, cShakeInput.length);

            byte[] recomputed = new byte[8];
            cShake.doFinal(recomputed, 0, 8);

            byte[] embedded = new byte[8];
            System.arraycopy(childDET, 8, embedded, 0, 8);

            Log.d(TAG, "Hash recomputed : " + bytesToHex(recomputed, 0, 8));
            Log.d(TAG, "Hash embedded   : " + bytesToHex(embedded,   0, 8));

            boolean match = Arrays.equals(recomputed, embedded);
            if (match) {
                Log.i(TAG, "DET hash valid");
            } else {
                Log.e(TAG, "DET hash mismatch - DNS public key does not match DET");
            }
            return match;

        } catch (Exception e) {
            Log.e(TAG, "Error in verifyDETHashLocal: " + e.getMessage(), e);
            return false;
        }
    }

    private static void handleEndorsementStructure(ByteBuffer endorsementStructureData, SAMType type, AircraftObject ac, AuthenticationData auth, SecureDroneIdDataManager dataManager) {
        int messageSize = endorsementStructureData.remaining() - SIGNATURE_SIZE;
        ByteBuffer sliceBuffer = endorsementStructureData.slice();
        sliceBuffer.limit(messageSize);
        byte[] entire_message = new byte[messageSize];
        sliceBuffer.get(entire_message);
        endorsementStructureData.position(endorsementStructureData.position() + messageSize);

        int VNB = endorsementStructureData.getInt();
        int VNA = endorsementStructureData.getInt();

        if (!verifyTimestamps(VNB, VNA)) {
            Log.e(TAG, "Timestamps were not verified successfully");
            return;
        }

        int evidenceSize = endorsementStructureData.remaining() - SIGNATURE_SIZE - DET_SIZE;
        ByteBuffer evidence = endorsementStructureData.slice();
        evidence.order(ByteOrder.LITTLE_ENDIAN).limit(evidenceSize);
        endorsementStructureData.position(endorsementStructureData.position() + evidenceSize);

        byte[] DET = new byte[DET_SIZE];
        endorsementStructureData.get(DET);

        byte[] publicKey = ac.getPublicKey();
        if (!ac.isDET(DET) || publicKey == null) {
            Log.e(TAG, "The DET is incorrect or the public key is still null");
            return;
        }

        byte[] signature = new byte[SIGNATURE_SIZE];
        endorsementStructureData.get(signature);

        boolean signatureValid = Ed25519.verify(signature, 0, publicKey, 0, entire_message, 0, messageSize);
        if (!signatureValid) {
            Log.e(TAG, "The signature verification was not successful");
            return;
        }

        switch (type) {
            case Wrapper:
                handleWrapper(ByteBuffer.wrap(entire_message), auth, dataManager, ac);
                break;
            case Manifest:
                handleManifest(ByteBuffer.wrap(entire_message), auth, ac);
                break;
            default:
        }
    }

    private static void handleWrapper(ByteBuffer wrapperData, AuthenticationData auth, SecureDroneIdDataManager dataManager, AircraftObject ac) {
        if ((wrapperData.remaining() % 25) != 0) {
            Log.e(TAG, "Wrapper sanity check failed");
            return;
        }
        int messageCount = wrapperData.remaining() / 25;
        Connection connection = ac.connection.getValue();
        if (connection == null) {
            Log.e(TAG, "Connection is null");
            return;
        }

        SecureDroneIdParser.Type[] messageTypes = new SecureDroneIdParser.Type[messageCount];
        for (int i = 0; i < messageCount; i++) {
            byte[] message = new byte[25];
            wrapperData.get(message);
            messageTypes[i] = dataManager.receiveVerifiedData(
                    message,
                    auth.getTimestamp(),
                    connection.macAddress,
                    ac.getMacAddress(),
                    connection.rssi,
                    connection.transportType
            );
        }

        Wrapper wrapper = new Wrapper(messageCount);
        wrapper.setMessageTypes(messageTypes);
        wrapper.setTimestamp(auth.getTimestamp());
        wrapper.setMsgCounter(auth.getMsgCounter());
        ac.wrapper.postValue(wrapper);
    }

    private static void handleManifest(ByteBuffer manifestData, AuthenticationData auth, AircraftObject ac) {
        int hashLength = 8;
        if ((manifestData.remaining() % hashLength) != 0) {
            return;
        }
        int hashCount = (manifestData.remaining() / hashLength) - 3;

        byte[] previousHash = new byte[HASH_SIZE];
        manifestData.get(previousHash);

        byte[] currentHash = new byte[HASH_SIZE];
        manifestData.get(currentHash);

        Identification id2 = ac.identification2.getValue();
        if (id2 != null && ac.manifestHashes.containsKey(id2.getUasIdAsString())) {
            if (Arrays.equals(previousHash, ac.manifestHashes.get(id2.getUasIdAsString()))) {
                ac.manifestVerified = true;
            } else {
                ac.manifestVerified = false;
            }
        }
        if (id2 != null) {
            ac.manifestHashes.put(id2.getUasIdAsString(), currentHash);
        }

        if (ac.manifestVerified) {
            byte[] dripLinkHash = new byte[HASH_SIZE];
            manifestData.get(dripLinkHash);

            // RFC 9575 section 4.4.3.2: on extended transports the Link hash covers the
            // Message Pack that carried the Link's authentication pages
            String dripLinkHex = Util.hex(dripLinkHash);
            if (!ac.packHashes.containsKey(dripLinkHex)) {
                Log.e(TAG, "Manifest DRIP Link hash " + dripLinkHex
                        + " matches no received Message Pack");
                return;
            }

            ArrayList<SecureDroneIdParser.Type> messageTypes = new ArrayList<>();
            for (int i = 0; i < hashCount; i++) {
                byte[] messageHash = new byte[HASH_SIZE];
                manifestData.get(messageHash);

                // On extended transports the manifest references the hash of a whole
                // Message Pack (RFC 9575 section 4.4.3.2); expand it to the hashes of
                // the messages it carried
                byte[][] subHashes = ac.packHashes.get(Util.hex(messageHash));
                if (subHashes != null) {
                    for (byte[] subHash : subHashes)
                        matchMessageHash(ac, subHash, messageTypes);
                } else {
                    matchMessageHash(ac, messageHash, messageTypes);
                }
            }

            Manifest manifest = new Manifest();
            manifest.setMessageTypes(messageTypes.toArray(new SecureDroneIdParser.Type[0]));
            manifest.setTimestamp(auth.getTimestamp());
            manifest.setMsgCounter(auth.getMsgCounter());
            ac.manifest.postValue(manifest);
        }
    }

    // Mark the stored message whose hash equals messageHash as verified by the manifest
    private static void matchMessageHash(AircraftObject ac, byte[] messageHash,
                                         ArrayList<SecureDroneIdParser.Type> messageTypes) {
        Identification identification1 = ac.identification1.getValue();
        if (identification1 != null && !identification1.isVerified()) {
            if (Arrays.equals(identification1.getHash(), messageHash)) {
                identification1.setVerified(true);
                ac.identification1.postValue(identification1);
                messageTypes.add(SecureDroneIdParser.Type.BASIC_ID);
            }
        }

        Identification identification2 = ac.identification2.getValue();
        if (identification2 != null && !identification2.isVerified()) {
            if (Arrays.equals(identification2.getHash(), messageHash)) {
                identification2.setVerified(true);
                ac.identification2.postValue(identification2);
                messageTypes.add(SecureDroneIdParser.Type.BASIC_ID);
            }
        }

        LocationData location = ac.location.getValue();
        if (location != null && !location.isVerified()) {
            if (Arrays.equals(location.getHash(), messageHash)) {
                location.setVerified(true);
                ac.location.postValue(location);
                messageTypes.add(SecureDroneIdParser.Type.LOCATION);
            }
        }

        SelfIdData selfid = ac.selfid.getValue();
        if (selfid != null && !selfid.isVerified()) {
            if (Arrays.equals(selfid.getHash(), messageHash)) {
                selfid.setVerified(true);
                ac.selfid.postValue(selfid);
                messageTypes.add(SecureDroneIdParser.Type.SELFID);
            }
        }

        SystemData system = ac.system.getValue();
        if (system != null && !system.isVerified()) {
            if (Arrays.equals(system.getHash(), messageHash)) {
                system.setVerified(true);
                ac.system.postValue(system);
                messageTypes.add(SecureDroneIdParser.Type.SYSTEM);
            }
        }

        OperatorIdData operatorid = ac.operatorid.getValue();
        if (operatorid != null && !operatorid.isVerified()) {
            if (Arrays.equals(operatorid.getHash(), messageHash)) {
                operatorid.setVerified(true);
                ac.operatorid.postValue(operatorid);
                messageTypes.add(SecureDroneIdParser.Type.OPERATOR_ID);
            }
        }
    }

    private static boolean verifyTimestamps(int ValidNotBeforeTimestamp, int ValidNotAfterTimestamp) {
        Timestamp VNB = new Timestamp((Constants.TIMESTAMP_OFFSET + ValidNotBeforeTimestamp) * 1000L);
        Timestamp VNA = new Timestamp((Constants.TIMESTAMP_OFFSET + ValidNotAfterTimestamp) * 1000L);
        Timestamp now = new Timestamp(System.currentTimeMillis());

        return !VNB.after(now) && !VNA.before(now);
    }

    // Hex utility
    private static String bytesToHex(byte[] bytes, int offset, int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = offset; i < offset + length && i < bytes.length; i++) {
            sb.append(String.format("%02x", bytes[i]));
        }
        return sb.toString();
    }
}