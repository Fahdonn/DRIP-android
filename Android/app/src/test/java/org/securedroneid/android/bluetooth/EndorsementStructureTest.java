package org.securedroneid.android.bluetooth;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.util.Log;

import androidx.arch.core.executor.testing.InstantTaskExecutorRule;

import org.bouncycastle.math.ec.rfc8032.Ed25519;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.securedroneid.android.Constants;
import org.securedroneid.android.data.AircraftObject;
import org.securedroneid.android.data.AuthenticationData;
import org.securedroneid.android.data.Identification;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * UA-Signed Evidence Structure (RFC 9575 section 4.1), little-endian:
 * [VNB (4)] [VNA (4)] [Evidence] [UA DET (16)] [UA Signature (64)],
 * where the signature covers everything before it.
 *
 * Regression: handleEndorsementStructure advanced the buffer position past the
 * signed content before calling getInt(), so VNB/VNA were decoded from the
 * first 8 signature bytes and verifyTimestamps rejected the structure — no
 * Manifest or Wrapper ever reached its handler. These tests feed a correctly
 * built Manifest SAM through handleSAMMessage and require the evidence to be
 * processed; they fail against the previous parsing.
 */
public class EndorsementStructureTest {

    // Manifest handling posts to LiveData; execute synchronously on the test thread.
    @Rule
    public final InstantTaskExecutorRule liveData = new InstantTaskExecutorRule();

    // Tested code logs via android.util.Log, whose stub throws in JVM unit tests
    private MockedStatic<Log> log;

    @Before
    public void mockLog() {
        log = Mockito.mockStatic(Log.class);
    }

    @After
    public void releaseLog() {
        log.close();
    }

    // Deterministic test keypair, not a real UA key
    private static final byte[] SEED = new byte[32];
    private static final byte[] PUBLIC_KEY = new byte[32];

    static {
        for (int i = 0; i < 32; i++) SEED[i] = (byte) (i + 1);
        Ed25519.generatePublicKey(SEED, 0, PUBLIC_KEY, 0);
    }

    private static final byte[] UA_DET = {
            (byte) 0x20, (byte) 0x01, (byte) 0x00, (byte) 0x38, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x05,
            (byte) 0x01, (byte) 0x02, (byte) 0x03, (byte) 0x04, (byte) 0x05, (byte) 0x06, (byte) 0x07, (byte) 0x08
    };

    private static final byte[] HASH_A = {1, 1, 1, 1, 1, 1, 1, 1};
    private static final byte[] HASH_B = {2, 2, 2, 2, 2, 2, 2, 2};

    /**
     * Builds a Manifest SAM whose evidence holds only the three mandatory hashes
     * (previous manifest, current manifest, DRIP Link), signed with the test key.
     */
    private static byte[] manifestSam(int vnb, int vna, byte[] previousHash, byte[] currentHash) {
        ByteBuffer signed = ByteBuffer.allocate(4 + 4 + 3 * 8 + 16).order(ByteOrder.LITTLE_ENDIAN);
        signed.putInt(vnb);
        signed.putInt(vna);
        signed.put(previousHash);
        signed.put(currentHash);
        signed.put(new byte[8]); // DRIP Link hash, unchecked on this branch
        signed.put(UA_DET);
        byte[] signedBytes = signed.array();

        byte[] signature = new byte[Ed25519.SIGNATURE_SIZE];
        Ed25519.sign(SEED, 0, signedBytes, 0, signedBytes.length, signature, 0);

        return ByteBuffer.allocate(1 + signedBytes.length + signature.length)
                .put((byte) DRIPDataManager.SAMType.Manifest.id)
                .put(signedBytes)
                .put(signature)
                .array();
    }

    private static byte[] manifestSam(byte[] previousHash, byte[] currentHash) {
        // VNB = DRIP epoch (2019-01-01); VNA = largest value verifyTimestamps can
        // represent without int overflow (2038-01-19)
        return manifestSam(0, Integer.MAX_VALUE - Constants.TIMESTAMP_OFFSET, previousHash, currentHash);
    }

    private static AircraftObject aircraftKnowing(byte[] det, byte[] publicKey) {
        AircraftObject ac = new AircraftObject(1L);
        Identification id = new Identification();
        id.setIdType(4); // Specific_Session_ID
        id.setUasId(det);
        ac.identification1.setValue(id);
        ac.identification2.setValue(id);
        ac.setPublicKey(publicKey);
        return ac;
    }

    private static void handle(byte[] sam, AircraftObject ac) {
        // Mirrors AircraftObject.combineAuthentication: little-endian SAM buffer
        DRIPDataManager.handleSAMMessage(ByteBuffer.wrap(sam).order(ByteOrder.LITTLE_ENDIAN),
                ac, new AuthenticationData(), null);
    }

    private static String uasIdKey(AircraftObject ac) {
        return ac.getIdentification2().getUasIdAsString();
    }

    @Test
    public void manifestHashesReadFromEvidenceNotSignature() {
        AircraftObject ac = aircraftKnowing(UA_DET, PUBLIC_KEY);
        handle(manifestSam(new byte[8], HASH_A), ac);
        assertArrayEquals(HASH_A, ac.manifestHashes.get(uasIdKey(ac)));
    }

    @Test
    public void manifestChainVerifiesAcrossConsecutiveManifests() {
        AircraftObject ac = aircraftKnowing(UA_DET, PUBLIC_KEY);
        handle(manifestSam(new byte[8], HASH_A), ac);
        handle(manifestSam(HASH_A, HASH_B), ac);
        // Only the chain state is asserted: posting the Manifest additionally
        // depends on hash checks outside this structure-parsing fix.
        assertTrue(ac.manifestVerified);
    }

    @Test
    public void expiredStructureRejected() {
        AircraftObject ac = aircraftKnowing(UA_DET, PUBLIC_KEY);
        handle(manifestSam(0, 0, new byte[8], HASH_A), ac); // VNA in the past
        assertTrue(ac.manifestHashes.isEmpty());
    }

    @Test
    public void tamperedSignatureRejected() {
        AircraftObject ac = aircraftKnowing(UA_DET, PUBLIC_KEY);
        byte[] sam = manifestSam(new byte[8], HASH_A);
        sam[sam.length - 1] ^= 1;
        handle(sam, ac);
        assertTrue(ac.manifestHashes.isEmpty());
    }

    @Test
    public void structureShorterThanFixedFieldsRejected() {
        AircraftObject ac = aircraftKnowing(UA_DET, PUBLIC_KEY);
        byte[] sam = new byte[1 + 4 + 4 + 16 + 64 - 1]; // one byte short of VNB+VNA+DET+signature
        sam[0] = (byte) DRIPDataManager.SAMType.Manifest.id;
        handle(sam, ac); // must not throw
        assertFalse(ac.manifestVerified);
    }
}
