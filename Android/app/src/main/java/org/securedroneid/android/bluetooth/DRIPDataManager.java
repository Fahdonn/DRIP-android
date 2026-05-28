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

    static Map<String, byte[]> hashes = new HashMap<>();
    static Set<DRIPLinkObject> pendingLinks = new HashSet<>();

    static boolean verified = false;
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

        // ── Log d'entrée obligatoire ─────────────────────────────────────────
        Log.d(TAG, "▶ handleSAMMessage appelé, bytes restants=" + SAMMessageData.remaining());

        if (SAMMessageData.remaining() == 0) {
            Log.e(TAG, "SAM Message vide — abandon");
            return;
        }

        byte type_int = SAMMessageData.get();
        Log.d(TAG, "  Type byte reçu = " + type_int);

        SAMType type = SAMType.fromId(type_int);
        if (type == null) {
            Log.e(TAG, "Type SAM inconnu (" + type_int + ") — vérifier le drone émetteur");
            return;
        }

        Log.d(TAG, "  SAMType identifié : " + type.name());

        switch (type) {
            case Link:
                handleLink(SAMMessageData, auth, ac);
                break;
            case Wrapper:
            case Manifest:
                handleEndorsementStructure(SAMMessageData, type, ac, auth, dataManager);
                break;
            default:
                Log.w(TAG, "Type SAM non géré : " + type.name());
        }
    }

    private static void recursivelyProcessingLinks(DRIPLinkObject verifiedLink, AircraftObject ac, AuthenticationData auth) {
        if (ac.isDET(verifiedLink.childDET)) {
            Log.d(TAG, "All link message has been verified");
            Link link = new Link();

            // On passe la clé publique du drone à l'objet Link
            link.setPublicKey(verifiedLink.childHI);

            link.setMsgCounter(auth.getMsgCounter());
            link.setTimestamp(auth.getTimestamp());

            ac.link.postValue(link);

            ac.setPublicKey(verifiedLink.childHI);
            return;
        }

        Iterator<DRIPLinkObject> iterator = pendingLinks.iterator();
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
        Log.d(TAG, "  handleLink → bytes restants=" + linkData.remaining());

        DRIPLinkObject dripLinkObject = new DRIPLinkObject(linkData);

        Log.d(TAG, "  childDET = " + bytesToHex(dripLinkObject.childDET, 0, 16));
        Log.d(TAG, "  childHI  = " + bytesToHex(dripLinkObject.childHI,  0, 32));

        dripLinkObject.verifySignature(dripLinkObject.childHI);

        if (!dripLinkObject.isVerified) {
            Log.e(TAG, "❌ Signature Link invalide — vérifier clé privée drone");
            return;
        }
        Log.i(TAG, "✅ Signature Link valide");

        if (!verifyDETHashLocal(dripLinkObject.childDET, dripLinkObject.childHI)) {
            Log.e(TAG, "❌ Hash DET invalide — régénérer DET avec cSHAKE128+HHIT");
            return;
        }
        Log.i(TAG, "✅ Auto-certification DET valide");

        ac.setPublicKey(dripLinkObject.childHI);
        recursivelyProcessingLinks(dripLinkObject, ac, auth);
    }

    // ── verifyDETHashLocal — cSHAKE128 avec S="HHIT" ────────────────────────────
    public static boolean verifyDETHashLocal(byte[] childDET, byte[] childHI) {
        try {
            Log.d(TAG, "  verifyDETHashLocal → DET[0:8]=" + bytesToHex(childDET, 0, 8));
            Log.d(TAG, "  verifyDETHashLocal → HI=" + bytesToHex(childHI, 0, childHI.length));

            // Upper 64 bits = les 8 premiers octets de la DET
            byte[] upper64 = new byte[8];
            System.arraycopy(childDET, 0, upper64, 0, 8);

            // Input = upper64 (8 bytes) + HOST_ID (32 bytes)
            byte[] cShakeInput = new byte[40];
            System.arraycopy(upper64,  0, cShakeInput, 0, 8);
            System.arraycopy(childHI,  0, cShakeInput, 8, 32);

            // ✅ cSHAKE128 : N="" (fonction name), S="HHIT" (customization)
            byte[] N = new byte[0];
            byte[] S = "HHIT".getBytes("UTF-8");

            CSHAKEDigest cShake = new CSHAKEDigest(128, N, S);
            cShake.update(cShakeInput, 0, cShakeInput.length);

            byte[] recomputedHash = new byte[8];
            cShake.doFinal(recomputedHash, 0, 8);

            // Hash embarqué = les 8 derniers octets de la DET (lower 64 bits)
            byte[] embeddedHash = new byte[8];
            System.arraycopy(childDET, 8, embeddedHash, 0, 8);

            Log.d(TAG, "  Hash recomputed : " + bytesToHex(recomputedHash, 0, 8));
            Log.d(TAG, "  Hash embedded   : " + bytesToHex(embeddedHash,   0, 8));

            boolean match = Arrays.equals(recomputedHash, embeddedHash);
            Log.i(TAG, match ? "✅ Hash DET valide" : "❌ Hash DET invalide");
            return match;

        } catch (Exception e) {
            Log.e(TAG, "Erreur cSHAKE : " + e.getMessage(), e);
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
        if (id2 != null && hashes.containsKey(id2.getUasIdAsString())) {
            if (Arrays.equals(previousHash, hashes.get(id2.getUasIdAsString()))) {
                verified = true;
            } else {
                verified = false;
            }
        }
        if (id2 != null) {
            hashes.put(id2.getUasIdAsString(), currentHash);
        }

        if (verified) {
            byte[] dripLinkHash = new byte[HASH_SIZE];
            manifestData.get(dripLinkHash);

            ArrayList<SecureDroneIdParser.Type> messageTypes = new ArrayList<>();
            for (int i = 0; i < hashCount; i++) {
                byte[] messageHash = new byte[HASH_SIZE];
                manifestData.get(messageHash);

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

            Manifest manifest = new Manifest();
            manifest.setMessageTypes(messageTypes.toArray(new SecureDroneIdParser.Type[0]));
            manifest.setTimestamp(auth.getTimestamp());
            manifest.setMsgCounter(auth.getMsgCounter());
            ac.manifest.postValue(manifest);
        }
    }

    private static boolean verifyTimestamps(int ValidNotBeforeTimestamp, int ValidNotAfterTimestamp) {
        Timestamp VNB = new Timestamp((Constants.TIMESTAMP_OFFSET + ValidNotBeforeTimestamp) * 1000L);
        Timestamp VNA = new Timestamp((Constants.TIMESTAMP_OFFSET + ValidNotAfterTimestamp) * 1000L);
        Timestamp now = new Timestamp(System.currentTimeMillis());

        return !VNB.after(now) && !VNA.before(now);
    }

    // ── Utilitaire hex ───────────────────────────────────────────────────────────
    private static String bytesToHex(byte[] bytes, int offset, int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = offset; i < offset + length && i < bytes.length; i++) {
            sb.append(String.format("%02x", bytes[i]));
        }
        return sb.toString();
    }
}