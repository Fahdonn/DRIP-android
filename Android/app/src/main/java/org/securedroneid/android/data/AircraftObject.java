/*
 * Copyright (C) 2019 Intel Corporation
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */
package org.securedroneid.android.data;

import android.util.Log;

import androidx.lifecycle.MutableLiveData;
import androidx.annotation.NonNull;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;

import org.bouncycastle.util.encoders.Hex;

import org.xbill.DNS.Lookup;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.RRset;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Type;
import org.xbill.DNS.ExtendedFlags;

import org.securedroneid.android.Constants;
import org.securedroneid.android.bluetooth.DRIPDataManager;
import org.securedroneid.android.bluetooth.SecureDroneIdDataManager;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;

public class AircraftObject {
    final public MutableLiveData<Connection> connection = new MutableLiveData<>();
    final public MutableLiveData<Identification> identification1 = new MutableLiveData<>();
    final public MutableLiveData<Identification> identification2 = new MutableLiveData<>();
    final public MutableLiveData<Identification> id1Shadow = new MutableLiveData<>();
    final public MutableLiveData<Identification> id2Shadow = new MutableLiveData<>();
    final public MutableLiveData<LocationData> location = new MutableLiveData<>();
    final public MutableLiveData<Manifest> manifest = new MutableLiveData<>();
    final public MutableLiveData<Wrapper> wrapper = new MutableLiveData<>();
    final public MutableLiveData<Link> link = new MutableLiveData<>();
    final public MutableLiveData<AuthenticationData> authentication = new MutableLiveData<>();
    final public MutableLiveData<SelfIdData> selfid = new MutableLiveData<>();
    final public MutableLiveData<SystemData> system = new MutableLiveData<>();
    final public MutableLiveData<OperatorIdData> operatorid = new MutableLiveData<>();
    final public MutableLiveData<DNSData> dns = new MutableLiveData<>();

    private static final String TAG = AircraftObject.class.getSimpleName();
    private final long macAddress;
    private byte[] publicKey;

    public AircraftObject(long macAddress) {
        this.macAddress = macAddress;
    }
    public long getMacAddress() { return macAddress; }

    public Connection getConnection() { return connection.getValue(); }
    public Identification getIdentification1() { return identification1.getValue(); }
    public Identification getIdentification2() { return identification2.getValue(); }
    public LocationData getLocation() { return location.getValue(); }
    public Manifest getManifest() { return manifest.getValue(); }
    public Wrapper getWrapper() { return wrapper.getValue(); }
    public Link getLink() { return link.getValue(); }
    public AuthenticationData getAuthentication() { return authentication.getValue(); }
    public SelfIdData getSelfID() { return selfid.getValue(); }
    public SystemData getSystem() { return system.getValue(); }
    public OperatorIdData getOperatorID() { return operatorid.getValue(); }

    // Non-zero authentication data pages do not contain the following fields. Save them for displaying
    private int authLastPageIndexSave;
    private int authLengthSave;
    private long authTimestampSave;

    // Multiple authentication messages are possible, each transmitting a part of the
    // authentication signature. Collect the data into authDataCombined.
    private final byte[] authDataCombined = new byte[Constants.MAX_AUTH_DATA];
    private static boolean[] pageMaskArray = new boolean[Constants.MAX_AUTH_DATA_PAGES];

    private long lastDnsLookupTime = 0;
    private static final long DNS_LOOKUP_INTERVAL_MS = 30000;


    public AuthenticationData combineAuthentication(AuthenticationData newData, SecureDroneIdDataManager dataManager) { // TODO: check that the msg version is the same before combining
        AuthenticationData currData = authentication.getValue();
        if (currData == null)
            currData = new AuthenticationData();

        currData.setMsgCounter(newData.getMsgCounter());
        currData.setTimestamp(newData.getTimestamp());
        currData.setMsgVersion(newData.getMsgVersion());

        int offset = 0;
        int amount = Constants.MAX_AUTH_PAGE_ZERO_SIZE;
        if (newData.getAuthDataPage() == 0)  {
            authLastPageIndexSave = newData.getAuthLastPageIndex();
            authLengthSave = newData.getAuthLength();
            authTimestampSave = newData.getAuthTimestamp();
        } else {
            offset = Constants.MAX_AUTH_PAGE_ZERO_SIZE + (newData.getAuthDataPage() - 1) * Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE;
            amount = Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE;
        }
        pageMaskArray[newData.getAuthDataPage()] = true;

        for (int i = offset; i < offset + amount; i++)
            authDataCombined[i] = newData.getAuthData()[i];

        currData.setAuthType(newData.getAuthType());
        currData.setAuthLastPageIndex(authLastPageIndexSave);
        currData.setAuthLength(authLengthSave);
        currData.setAuthTimestamp(authTimestampSave);
        currData.setAuthData(authDataCombined);

        Log.d("CombineAuth", "Page reçue = " + newData.getAuthDataPage()
                + " | lastPageIndex attendu = " + authLastPageIndexSave
                + " | Type = " + currData.getAuthType()
                + " | Longueur totale = " + authLengthSave);

        if (authLastPageIndexSave == newData.getAuthDataPage() && currData.getAuthType() == AuthenticationData.AuthTypeEnum.Specific_Authentication){

            int nonFECPages = (authLengthSave - Constants.MAX_AUTH_PAGE_ZERO_SIZE) / Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE;
            if (authLastPageIndexSave > nonFECPages - 1){
                int additionalPages = (authLengthSave - Constants.MAX_AUTH_PAGE_ZERO_SIZE) % Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE == 0 ? 2 : 1;
                int additionalDataLen = 0;

                additionalDataLen  = authDataCombined[authLengthSave];

                int numOfFalse = 0;
                int missingPageIndex = 0;
                for(int i = 0; i <= authLastPageIndexSave ; i++){
                    if (!pageMaskArray[i]){
                        numOfFalse += 1;
                        missingPageIndex = i;
                    }
                }
                Log.i("AircraftObject", "Index of missing page: " + missingPageIndex);
                Log.i("AircraftObject", "additionalDataLen: " + additionalDataLen);

                if (additionalDataLen > 0 && numOfFalse == 1){
                    Log.i("AircraftObject", "additionalDataLen > 0 && numOfFalse == 1");
                    byte[] missingPage = new byte[Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE];

                    byte[] headerPageZero = new byte[6];
                    headerPageZero[0] = (byte)authLastPageIndexSave;
                    headerPageZero[1] = (byte)authLengthSave;

                    headerPageZero[5] = (byte)(authTimestampSave >> 24);
                    headerPageZero[4] = (byte)(authTimestampSave >> 16);
                    headerPageZero[3] = (byte)(authTimestampSave >> 8);
                    headerPageZero[2] = (byte)(authTimestampSave);

                    for (int i = 0; i < headerPageZero.length; i++ ){
                        missingPage[i] ^= headerPageZero[i];
                    }

                    for (int i = 0; i < Constants.MAX_AUTH_PAGE_ZERO_SIZE; i++ ){
                        missingPage[i+6] ^= authDataCombined[i];
                    }

                    for (int i = 1; i <= authLastPageIndexSave - additionalPages; i++){
                        if (i != missingPageIndex){
                            int pageStart = Constants.MAX_AUTH_PAGE_ZERO_SIZE + ((i-1) * Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE);
                            for (int j = 0; j < Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE; j++){
                                missingPage[j] ^= authDataCombined[pageStart + j];
                            }
                        }
                    }

                    for (int i = 0; i < additionalDataLen; i++){
                        missingPage[i] ^= authDataCombined[Constants.MAX_AUTH_PAGE_ZERO_SIZE + (authLastPageIndexSave-1)*Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE + i];
                    }


                    if (missingPageIndex == 0)
                        System.arraycopy(missingPage,0,authDataCombined, 0, Constants.MAX_AUTH_PAGE_ZERO_SIZE);
                    else
                        System.arraycopy(missingPage,0,authDataCombined, Constants.MAX_AUTH_PAGE_ZERO_SIZE + (missingPageIndex-1)*Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE, Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE);



                    Log.i("AircraftObject", "Copied the array");
                }
                Log.i("AircraftObject", "NumOfFalse: " + numOfFalse);



            }

            ByteBuffer byteBuffer = ByteBuffer.wrap(currData.getAuthData(), 0, currData.getAuthLength());
            byteBuffer.order(ByteOrder.LITTLE_ENDIAN);

            Arrays.fill(pageMaskArray, false);
            authLastPageIndexSave = 0;
            authLengthSave = 0;
            authTimestampSave = 0;



            DRIPDataManager.handleSAMMessage(byteBuffer, this, currData, dataManager);
        }

        return currData;
    }

    private int idToShow = 0;

    // When two different BasicId messages have been received, use this function to force a periodic
    // swap between their uasId in the list view. It is assumed this is called once per second.
    // The change logic is slowed down to once per three seconds.
    public void updateShadowBasicId() {
        switch (idToShow) {
            case 0:
                id1Shadow.setValue(identification1.getValue());
                idToShow++;
                break;
            case 3:
                Identification id2 = identification2.getValue();
                if (id2 != null && id2.getIdType() != Identification.IdTypeEnum.None)
                    id2Shadow.setValue(identification2.getValue());
                idToShow++;
                break;
            case 6:
                idToShow = 0;
                break;
            default:
                idToShow++;
        }
    }

    public void dnsLookup(Identification id) {
        long now = System.currentTimeMillis();
        if (now - lastDnsLookupTime < DNS_LOOKUP_INTERVAL_MS) {
            Log.d(TAG, "DNS lookup skipped (cooldown)");
            return;
        }
        lastDnsLookupTime = now;

        byte[] uasIdBytes = id.getUasId();
        StringBuilder hexBuilder = new StringBuilder();
        for (int i = 0; i < 16 && i < uasIdBytes.length; i++) {
            hexBuilder.append(String.format("%02x", uasIdBytes[i] & 0xFF));
        }
        final String domain = buildReversedIPv6(hexBuilder.toString());
        Log.d(TAG, "Started lookup on: " + domain);

        try {
            SimpleResolver resolver = new SimpleResolver(Constants.DNS_SERVER);
            resolver.setEDNS(0, 0, ExtendedFlags.DO, new java.util.ArrayList<>()); // Activate DNSSEC OK

            new Thread() {
                public void run() {
                    try {
                        // Étape 1 : PTR lookup
                        Lookup ptrLookup = new Lookup(domain, Type.PTR);
                        ptrLookup.setResolver(resolver);
                        ptrLookup.run();
                        if (ptrLookup.getResult() != Lookup.SUCCESSFUL) {
                            Log.e(TAG, "PTR failed: " + ptrLookup.getErrorString());
                            return;
                        }
                        String fqdn = ptrLookup.getAnswers()[0].rdataToString();
                        Log.d(TAG, "FQDN: " + fqdn);

                        // Étape 2 : TXT lookup avec vérification RRSIG
                        Name fqdnName = Name.fromString(fqdn.endsWith(".") ? fqdn : fqdn + ".");
                        Message txtQuery = Message.newQuery(
                                Record.newRecord(fqdnName, Type.TXT, org.xbill.DNS.DClass.IN)
                        );
                        Message txtResponse = resolver.send(txtQuery);

                        // Vérifier la présence d'un RRSIG
                        boolean dnssecValid = false;
                        String txtData = null;

                        for (RRset rrset : txtResponse.getSectionRRsets(Section.ANSWER)) {
                            if (rrset.getType() == Type.TXT) {
                                Record rec = rrset.rrs().get(0);
                                txtData = rec.rdataToString();
                            }
                            if (!rrset.sigs().isEmpty()) {
                                dnssecValid = true;
                                Log.d(TAG, "RRSIG found — DNSSEC valid");
                            }
                        }

                        if (txtData != null) {
                            Log.d(TAG, "TXT: " + txtData);
                            Log.d(TAG, "DNSSEC valid: " + dnssecValid);
                            parseTXTRecord(txtData, fqdn, dnssecValid);
                        } else {
                            Log.e(TAG, "TXT not found");
                        }

                    } catch (Exception e) {
                        Log.e(TAG, "DNS error: " + e.getMessage());
                    }
                }
            }.start();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private void parseTXTRecord(String txt, String fqdn, boolean dnssecValid) {
        txt = txt.replace("\"", "").trim();
        String mfg = "", sn = "", model = "", status = "", pubkey = "";
        for (String part : txt.split(";")) {
            String[] kv = part.split("=", 2);
            if (kv.length == 2) {
                switch (kv[0].trim()) {
                    case "mfg":        mfg    = kv[1].trim(); break;
                    case "sn":         sn     = kv[1].trim(); break;
                    case "model":      model  = kv[1].trim(); break;
                    case "reg_status": status = kv[1].trim(); break;
                    case "pubkey":     pubkey = kv[1].trim(); break;
                }
            }
        }
        Log.d(TAG, "pubkey: " + pubkey);

        boolean hashOk = false;

        if (!pubkey.isEmpty()) {
            try {
                byte[] pubKeyBytes = android.util.Base64.decode(
                        pubkey, android.util.Base64.DEFAULT);
                Log.d(TAG, "Decoded public key: " + pubKeyBytes.length + " bytes");

                if (pubKeyBytes.length != 32) {
                    Log.e(TAG, "Invalid DNS public key: " + pubKeyBytes.length
                            + " bytes (expected 32)");
                    dns.postValue(new DNSData(mfg, sn, model, status, fqdn, pubkey,
                            dnssecValid, false));
                    return;
                }

                setPublicKey(pubKeyBytes);

                byte[] detBytes = getDETBytes();
                if (detBytes != null) {
                    hashOk = DRIPDataManager.verifyDETHashLocal(detBytes, pubKeyBytes);
                    if (hashOk) {
                        Log.i(TAG, "DET hash verified - DNS key matches DET");
                    } else {
                        Log.e(TAG, "DET hash mismatch - DNS key does not match DET");
                    }
                } else {
                    Log.e(TAG, "DET not found in BasicID");
                }

            } catch (Exception e) {
                Log.e(TAG, "Error decoding base64 public key: " + e.getMessage());
            }
        } else {
            Log.e(TAG, "No public key found in DNS TXT record");
        }

        dns.postValue(new DNSData(mfg, sn, model, status, fqdn, pubkey, dnssecValid, hashOk));
    }

    // Retrieve the 16-byte DET from identification1 or identification2
    private byte[] getDETBytes() {
        Identification id1 = identification1.getValue();
        if (id1 != null
                && id1.getIdType() == Identification.IdTypeEnum.Specific_Session_ID) {
            byte[] raw = id1.getUasId();
            if (raw != null && raw.length >= 16)
                return Arrays.copyOf(raw, 16);
        }
        Identification id2 = identification2.getValue();
        if (id2 != null
                && id2.getIdType() == Identification.IdTypeEnum.Specific_Session_ID) {
            byte[] raw = id2.getUasId();
            if (raw != null && raw.length >= 16)
                return Arrays.copyOf(raw, 16);
        }
        return null;
    }

    private void parseDNSRecord(String rr){
        String CBOREncoded= rr.split(" ")[2];
        byte [] bCBOREncoded= Hex.decode(CBOREncoded);
        try {

            CBORFactory cborFactory = new CBORFactory();
            ObjectMapper objectMapper = new ObjectMapper(cborFactory);

            ArrayList decodedObject = objectMapper.readValue(bCBOREncoded, ArrayList.class);
            Log.d(TAG,"Entity Type:" +decodedObject.get(0)+" Abbreviation: "+decodedObject.get(1));

            DNSData dnsData = new DNSData(decodedObject.get(1).toString());
            dns.postValue(dnsData);
        }
        catch (IOException exception){
            Log.e(TAG,"Decode CBOR message failed:" +exception.getMessage());
        }

    }
    private String buildReversedIPv6(String DET){
        String apex="ip6.arpa";
        StringBuilder sb=new StringBuilder();
        for(int i=DET.length()-1;i>=0;i--){
            sb.append(DET.charAt(i));
            sb.append('.');
        }
        return sb.append(apex).toString();
    }

    public static String readBits(byte[] data, int offset, int numBits) {
        StringBuilder result = new StringBuilder();
        int bitIndex = 0;

        for (int i = offset; bitIndex < numBits; i++) {
            int byteIndex = i / 8;
            int bitOffset = i % 8;

            int mask = 1 << (7 - bitOffset); // Create a mask for the current bit

            if ((data[byteIndex] & mask) != 0) {
                result.append("1");
            } else {
                result.append("0");
            }

            bitIndex++;
        }

        return binaryToHex(result.toString());
    }

    // Convert binary string to hexadecimal
    public static String binaryToHex(String binaryString) {
        int remainder = binaryString.length() % 4;
        String output = "";
        if(remainder != 0) {
            int desiredLength = binaryString.length() + remainder;
            binaryString = String.format("%" + desiredLength + "s", binaryString).replace(' ', '0');
        }
        for (int i = 0; i < binaryString.length(); i += 4) {
            String substring = binaryString.substring(i, i + 4);
            output += Integer.toString(Integer.parseInt(substring, 2), 16);
        }
        return output;
    }

    @Override @NonNull
    public String toString() {
        return "AircraftObject{" +
                "macAddress=" + macAddress +
                ", identification1=" + identification1 +
                ", identification2=" + identification2 +
                '}';
    }

    public boolean isDET(byte[] DET) {
        Identification id1 = identification1.getValue();
        Identification id2 = identification2.getValue();

        if(id1 == null || id2 == null) {
            return false;
        }

        if(id1.getIdType() == Identification.IdTypeEnum.Specific_Session_ID) {
            return Arrays.equals(DET,id1.getUasId());
        } else if(id2.getIdType() == Identification.IdTypeEnum.Specific_Session_ID) {
            return Arrays.equals(DET,id2.getUasId());
        }

        return false;
    }

    public byte[] getPublicKey() {
        return this.publicKey;
    }

    public void setPublicKey(byte[] pubKey) {
        this.publicKey = pubKey;
    }


}
