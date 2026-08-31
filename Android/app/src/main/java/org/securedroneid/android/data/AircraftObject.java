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

import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Lookup;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.RRset;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.Record;
import org.xbill.DNS.Resolver;
import org.xbill.DNS.Section;
import org.xbill.DNS.SimpleResolver;
import org.xbill.DNS.Type;
import org.xbill.DNS.ExtendedFlags;
import org.xbill.DNS.dnssec.ValidatingResolver;

import org.securedroneid.android.Constants;
import org.securedroneid.android.bluetooth.DRIPDataManager;
import org.securedroneid.android.bluetooth.DRIPLinkObject;
import org.securedroneid.android.bluetooth.SecureDroneIdDataManager;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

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
    // Per-aircraft page-received bitmap. Was static, which let concurrent drones corrupt each
    // other's Authentication reassembly / FEC reconstruction.
    private final boolean[] pageMaskArray = new boolean[Constants.MAX_AUTH_DATA_PAGES];

    // Per-aircraft DRIP endorsement/manifest state. These were static in DRIPDataManager, so one
    // drone's Link chain and Manifest verification could bleed into another's. Owned here and
    // accessed from DRIPDataManager via the AircraftObject passed to each handler.
    public final Set<DRIPLinkObject> pendingLinks = new HashSet<>();
    public final Map<String, byte[]> manifestHashes = new HashMap<>();
    public boolean manifestVerified = false;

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

            try {
                int nonFECPages = (authLengthSave - Constants.MAX_AUTH_PAGE_ZERO_SIZE) / Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE;
                if (authLastPageIndexSave > nonFECPages - 1){
                    int additionalPages = (authLengthSave - Constants.MAX_AUTH_PAGE_ZERO_SIZE) % Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE == 0 ? 2 : 1;
                    int additionalDataLen = 0;

                    // authLengthSave is attacker-controlled (0..MAX_AUTH_DATA); guard the read
                    // (authLengthSave == buffer length would be out of bounds).
                    if (authLengthSave >= 0 && authLengthSave < authDataCombined.length) {
                        additionalDataLen = authDataCombined[authLengthSave];
                    } else {
                        Log.w("AircraftObject", "Invalid auth length " + authLengthSave + ", skipping FEC");
                    }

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
                                for (int j = 0; j < Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE && (pageStart + j) < authDataCombined.length; j++){
                                    missingPage[j] ^= authDataCombined[pageStart + j];
                                }
                            }
                        }

                        // additionalDataLen comes from the wire: clamp to the page size and the
                        // buffer bounds so a hostile value cannot overflow either array.
                        int tail = Constants.MAX_AUTH_PAGE_ZERO_SIZE + (authLastPageIndexSave - 1) * Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE;
                        int tailLen = Math.min(additionalDataLen, Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE);
                        for (int i = 0; i < tailLen && (tail + i) < authDataCombined.length; i++){
                            missingPage[i] ^= authDataCombined[tail + i];
                        }

                        if (missingPageIndex == 0) {
                            System.arraycopy(missingPage, 0, authDataCombined, 0, Constants.MAX_AUTH_PAGE_ZERO_SIZE);
                        } else {
                            int dst = Constants.MAX_AUTH_PAGE_ZERO_SIZE + (missingPageIndex - 1) * Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE;
                            if (dst >= 0 && dst + Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE <= authDataCombined.length) {
                                System.arraycopy(missingPage, 0, authDataCombined, dst, Constants.MAX_AUTH_PAGE_NON_ZERO_SIZE);
                            }
                        }

                        Log.i("AircraftObject", "Copied the array");
                    }
                    Log.i("AircraftObject", "NumOfFalse: " + numOfFalse);
                }

                // Clamp the SAM buffer length; authLength is attacker-controlled and a bad value
                // would otherwise make ByteBuffer.wrap or the DRIP layer throw.
                int samLen = Math.max(0, Math.min(currData.getAuthLength(), currData.getAuthData().length));
                ByteBuffer byteBuffer = ByteBuffer.wrap(currData.getAuthData(), 0, samLen);
                byteBuffer.order(ByteOrder.LITTLE_ENDIAN);

                DRIPDataManager.handleSAMMessage(byteBuffer, this, currData, dataManager);
            } catch (Exception e) {
                // Malformed or hostile Authentication pages must never crash the receiver.
                Log.e("AircraftObject", "Auth reassembly aborted: " + e.getMessage());
            } finally {
                // Reset ONLY the FEC page bitmap so the next broadcast cycle restarts clean.
                // Keep the length / timestamp / last-page fields: they are refreshed by the next
                // page-0, and keeping them stops the Authentication view from flickering to
                // "0 bytes" when a page-0 is momentarily missed between cycles (BLE is lossy).
                Arrays.fill(pageMaskArray, false);
            }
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
            final Resolver resolver = buildDnsResolver();
            final boolean dnssecEnabled = Constants.DNSSEC_VALIDATION_ENABLED
                    && resolver instanceof ValidatingResolver;

            new Thread() {
                public void run() {
                    try {
                        Name ptrName = Name.fromString(domain.endsWith(".") ? domain : domain + ".");

                        // Registry path (draft-ietf-drip-registries): the DET's reverse name
                        // carries an endorsement certificate whose Ed25519 SPKI is the HI
                        Message certResponse = resolver.sendAsync(
                                Message.newQuery(Record.newRecord(ptrName,
                                        Constants.DNS_RR_DET_CERT, DClass.IN)))
                                .toCompletableFuture().get();
                        byte[] registryKey = extractEd25519SpkiKey(certRdata(certResponse));
                        if (registryKey != null) {
                            boolean certSecure = isSecure(certResponse, dnssecEnabled);
                            Log.d(TAG, "DET certificate found (secure=" + certSecure + ")");
                            parseTXTRecord("pubkey=" + android.util.Base64.encodeToString(
                                    registryKey, android.util.Base64.NO_WRAP), domain, certSecure);
                            return;
                        }

                        // Legacy path: reverse PTR lookup (DET -> FQDN), then forward TXT.
                        // Sent as raw queries so we can read the AD (Authenticated Data) flag
                        // the validating resolver sets.
                        Message ptrResponse = resolver.sendAsync(
                                Message.newQuery(Record.newRecord(ptrName, Type.PTR, DClass.IN)))
                                .toCompletableFuture().get();
                        if (ptrResponse.getRcode() != Rcode.NOERROR) {
                            // With validation on, SERVFAIL means the answer is bogus, not absent.
                            Log.e(TAG, "PTR lookup failed: " + Rcode.string(ptrResponse.getRcode()));
                            return;
                        }
                        String fqdn = null;
                        for (RRset rrset : ptrResponse.getSectionRRsets(Section.ANSWER)) {
                            if (rrset.getType() == Type.PTR) {
                                fqdn = rrset.rrs().get(0).rdataToString();
                            }
                        }
                        if (fqdn == null) {
                            Log.e(TAG, "No PTR answer for " + domain);
                            return;
                        }
                        boolean ptrSecure = isSecure(ptrResponse, dnssecEnabled);
                        Log.d(TAG, "FQDN: " + fqdn + " (PTR secure=" + ptrSecure + ")");

                        // Step 2: forward TXT lookup (public key + metadata).
                        Name fqdnName = Name.fromString(fqdn.endsWith(".") ? fqdn : fqdn + ".");
                        Message txtResponse = resolver.sendAsync(
                                Message.newQuery(Record.newRecord(fqdnName, Type.TXT, DClass.IN)))
                                .toCompletableFuture().get();
                        if (txtResponse.getRcode() != Rcode.NOERROR) {
                            Log.e(TAG, "TXT lookup failed: " + Rcode.string(txtResponse.getRcode()));
                            return;
                        }
                        String txtData = null;
                        for (RRset rrset : txtResponse.getSectionRRsets(Section.ANSWER)) {
                            if (rrset.getType() == Type.TXT) {
                                txtData = rrset.rrs().get(0).rdataToString();
                            }
                        }
                        boolean txtSecure = isSecure(txtResponse, dnssecEnabled);

                        // The DNS answer is trusted only when BOTH trees validate: the reverse
                        // chain (ORCHID->RAA->HDA) proves the DET is registered, the forward chain
                        // (driplab.example) authenticates the published public key.
                        boolean dnssecValid = ptrSecure && txtSecure;

                        if (txtData != null) {
                            Log.d(TAG, "TXT: " + txtData + " (DNSSEC valid=" + dnssecValid + ")");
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

    // Rdata of the first DET-certificate record in the answer, or null
    private static byte[] certRdata(Message response) {
        if (response.getRcode() != Rcode.NOERROR)
            return null;
        for (RRset rrset : response.getSectionRRsets(Section.ANSWER)) {
            if (rrset.getType() == Constants.DNS_RR_DET_CERT) {
                return rrset.rrs().get(0).rdataToWireCanonical();
            }
        }
        return null;
    }

    // Extract the 32-byte Ed25519 public key from the SubjectPublicKeyInfo inside the DET
    // certificate rdata: OID 1.3.101.112 followed by a 33-byte BIT STRING (06 03 2B 65 70
    // 03 21 00 <key>). The signature algorithm reuses the OID but with a 65-byte BIT STRING,
    // so the pattern is unambiguous.
    static byte[] extractEd25519SpkiKey(byte[] rdata) {
        if (rdata == null)
            return null;
        final byte[] pattern = {0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00};
        for (int i = 0; i + pattern.length + 32 <= rdata.length; i++) {
            boolean match = true;
            for (int j = 0; j < pattern.length; j++) {
                if (rdata[i + j] != pattern[j]) {
                    match = false;
                    break;
                }
            }
            if (match)
                return Arrays.copyOfRange(rdata, i + pattern.length, i + pattern.length + 32);
        }
        return null;
    }

    /**
     * Build the DNS resolver. When {@link Constants#DNSSEC_VALIDATION_ENABLED} is set, wrap the
     * stub resolver in a dnsjava ValidatingResolver anchored on the IANA root zone keys so
     * answers are cryptographically validated (bogus answers come back as SERVFAIL). When
     * disabled - or if the anchors fail to load - fall back to the plain stub resolver, so a
     * DNSSEC problem can never block resolution entirely.
     */
    private Resolver buildDnsResolver() throws Exception {
        SimpleResolver base = new SimpleResolver(Constants.DNS_SERVER);
        base.setEDNS(0, 0, ExtendedFlags.DO, new ArrayList<>()); // request DNSSEC records
        if (!Constants.DNSSEC_VALIDATION_ENABLED) {
            return base;
        }
        try {
            ValidatingResolver vr = new ValidatingResolver(base);
            vr.loadTrustAnchors(new ByteArrayInputStream(
                    Constants.DNSSEC_TRUST_ANCHORS.getBytes(StandardCharsets.UTF_8)));
            return vr;
        } catch (Exception e) {
            Log.e(TAG, "DNSSEC trust anchor load failed, falling back to non-validating: "
                    + e.getMessage());
            return base;
        }
    }

    /**
     * Whether a response is DNSSEC-authenticated. With validation enabled this is the AD flag set
     * by the ValidatingResolver; otherwise it falls back to the legacy heuristic (an RRSIG being
     * present), which proves nothing cryptographically but preserves the previous behaviour.
     */
    private static boolean isSecure(Message response, boolean dnssecEnabled) {
        if (dnssecEnabled) {
            return response.getHeader().getFlag(Flags.AD);
        }
        for (RRset rrset : response.getSectionRRsets(Section.ANSWER)) {
            if (!rrset.sigs().isEmpty()) {
                return true;
            }
        }
        return false;
    }

    // DNSSEC-validated HDA (parent) public keys, keyed by HDA DET hex, populated asynchronously
    // so the Link's HDA endorsement can be checked without blocking the BLE receive thread.
    private final Map<String, byte[]> hdaKeyCache = new HashMap<>();
    private final Set<String> hdaFetchInFlight = new HashSet<>();

    /**
     * Return the DNSSEC-validated public key of the parent HDA (identified by its DET) if already
     * resolved; otherwise kick off an async DNS fetch and return null for now. The Link's HDA
     * endorsement signature is verified with this key.
     */
    public byte[] getVerifiedHdaKey(byte[] hdaDet) {
        final String cacheKey = hexOf(hdaDet);
        synchronized (hdaKeyCache) {
            if (hdaKeyCache.containsKey(cacheKey)) return hdaKeyCache.get(cacheKey);
            if (hdaFetchInFlight.contains(cacheKey)) return null;
            hdaFetchInFlight.add(cacheKey);
        }
        final byte[] det = hdaDet.clone();
        new Thread(() -> {
            byte[] pub = resolveDetKey(det);
            // The HDA key must itself hash to the HDA DET (self-certifying, RFC 9374).
            boolean ok = pub != null && DRIPDataManager.verifyDETHashLocal(det, pub);
            synchronized (hdaKeyCache) {
                if (ok) hdaKeyCache.put(cacheKey, pub);
                hdaFetchInFlight.remove(cacheKey);
            }
            Log.i(TAG, ok ? "HDA key resolved and validated" : "HDA key resolution failed");
        }).start();
        return null;
    }

    /**
     * Synchronously resolve a DET's DNSSEC-validated Ed25519 public key from DNS (reverse PTR ->
     * FQDN -> TXT pubkey). Returns null on any failure, including DNSSEC validation failure. Must
     * be called off the main / BLE thread.
     */
    public byte[] resolveDetKey(byte[] det) {
        try {
            Resolver resolver = buildDnsResolver();
            boolean dnssecEnabled = Constants.DNSSEC_VALIDATION_ENABLED
                    && resolver instanceof ValidatingResolver;
            String domain = buildReversedIPv6(hexOf(det));
            Name ptrName = Name.fromString(domain.endsWith(".") ? domain : domain + ".");

            // Registry path: DET certificate at the reverse name
            Message cert = resolver.sendAsync(
                    Message.newQuery(Record.newRecord(ptrName,
                            Constants.DNS_RR_DET_CERT, DClass.IN)))
                    .toCompletableFuture().get();
            if (!dnssecEnabled || isSecure(cert, true)) {
                byte[] registryKey = extractEd25519SpkiKey(certRdata(cert));
                if (registryKey != null)
                    return registryKey;
            }

            // Legacy path: PTR -> FQDN -> TXT pubkey
            Message ptr = resolver.sendAsync(
                    Message.newQuery(Record.newRecord(ptrName, Type.PTR, DClass.IN)))
                    .toCompletableFuture().get();
            if (ptr.getRcode() != Rcode.NOERROR || (dnssecEnabled && !isSecure(ptr, true)))
                return null;
            String fqdn = null;
            for (RRset rr : ptr.getSectionRRsets(Section.ANSWER))
                if (rr.getType() == Type.PTR) fqdn = rr.rrs().get(0).rdataToString();
            if (fqdn == null) return null;
            Name fqdnName = Name.fromString(fqdn.endsWith(".") ? fqdn : fqdn + ".");
            Message txt = resolver.sendAsync(
                    Message.newQuery(Record.newRecord(fqdnName, Type.TXT, DClass.IN)))
                    .toCompletableFuture().get();
            if (txt.getRcode() != Rcode.NOERROR || (dnssecEnabled && !isSecure(txt, true)))
                return null;
            for (RRset rr : txt.getSectionRRsets(Section.ANSWER))
                if (rr.getType() == Type.TXT) return extractPubKey(rr.rrs().get(0).rdataToString());
            return null;
        } catch (Exception e) {
            Log.e(TAG, "resolveDetKey failed: " + e.getMessage());
            return null;
        }
    }

    private static byte[] extractPubKey(String txt) {
        txt = txt.replace("\"", "").trim();
        for (String part : txt.split(";")) {
            String[] kv = part.split("=", 2);
            if (kv.length == 2 && kv[0].trim().equals("pubkey")) {
                byte[] k = android.util.Base64.decode(kv[1].trim(), android.util.Base64.DEFAULT);
                return (k != null && k.length == 32) ? k : null;
            }
        }
        return null;
    }

    private static String hexOf(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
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
