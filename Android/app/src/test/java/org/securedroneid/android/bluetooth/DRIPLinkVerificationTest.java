package org.securedroneid.android.bluetooth;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.util.Log;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * Test vectors are a DRIP Link (Broadcast Endorsement HDA -> UA) captured over the air
 * from an RFC 9374/9575 compliant transmitter.
 * Layout: [SAM type (1)] [VNB (4)] [VNA (4)] [childDET (16)] [childHI (32)]
 * [parentDET (16)] [signature by parent key (64)].
 */
public class DRIPLinkVerificationTest {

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

    private static final byte[] UA_LINK_SAM = {
            (byte) 0x01, (byte) 0x80, (byte) 0x59, (byte) 0x18, (byte) 0x0E, (byte) 0x00, (byte) 0x12, (byte) 0xDC,
            (byte) 0x11, (byte) 0x20, (byte) 0x01, (byte) 0x00, (byte) 0x38, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x05, (byte) 0xB7, (byte) 0x99, (byte) 0xC3, (byte) 0x54, (byte) 0xE8, (byte) 0x00, (byte) 0x6F,
            (byte) 0x0D, (byte) 0xF1, (byte) 0x91, (byte) 0xEC, (byte) 0x95, (byte) 0x9D, (byte) 0xCE, (byte) 0xF7,
            (byte) 0x31, (byte) 0x4F, (byte) 0x24, (byte) 0x64, (byte) 0xCF, (byte) 0x65, (byte) 0x7F, (byte) 0xFF,
            (byte) 0xAA, (byte) 0x17, (byte) 0x4B, (byte) 0xF3, (byte) 0x1F, (byte) 0x9F, (byte) 0x18, (byte) 0xC6,
            (byte) 0x56, (byte) 0x6C, (byte) 0xB0, (byte) 0xD5, (byte) 0xAD, (byte) 0xCF, (byte) 0xF8, (byte) 0x2C,
            (byte) 0x3E, (byte) 0x20, (byte) 0x01, (byte) 0x00, (byte) 0x38, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x05, (byte) 0xB0, (byte) 0x2B, (byte) 0x89, (byte) 0xA1, (byte) 0x5A, (byte) 0x42, (byte) 0xD9,
            (byte) 0xBA, (byte) 0x25, (byte) 0x21, (byte) 0xFF, (byte) 0x68, (byte) 0x29, (byte) 0x6A, (byte) 0x15,
            (byte) 0x65, (byte) 0xCE, (byte) 0xCE, (byte) 0x23, (byte) 0xB8, (byte) 0x5F, (byte) 0x57, (byte) 0x8B,
            (byte) 0x9E, (byte) 0x4E, (byte) 0x30, (byte) 0x2C, (byte) 0x68, (byte) 0x1E, (byte) 0xF4, (byte) 0xF4,
            (byte) 0x51, (byte) 0x98, (byte) 0x2F, (byte) 0xAE, (byte) 0x59, (byte) 0xFE, (byte) 0x83, (byte) 0x16,
            (byte) 0x5D, (byte) 0x16, (byte) 0x9C, (byte) 0x18, (byte) 0xF1, (byte) 0xDE, (byte) 0x03, (byte) 0x05,
            (byte) 0x41, (byte) 0x91, (byte) 0xAA, (byte) 0x13, (byte) 0x65, (byte) 0x5E, (byte) 0x1A, (byte) 0xF7,
            (byte) 0xFE, (byte) 0x90, (byte) 0x7A, (byte) 0xC1, (byte) 0x22, (byte) 0xFA, (byte) 0x72, (byte) 0xCD,
            (byte) 0x21, (byte) 0xE0, (byte) 0x80, (byte) 0x58, (byte) 0xB5, (byte) 0x42, (byte) 0x95, (byte) 0x3A,
            (byte) 0x08
    };

    // HI of the endorsing HDA (childHI of the HDA's own Link in the same chain)
    private static final byte[] HDA_HI = {
            (byte) 0xBB, (byte) 0x6E, (byte) 0x88, (byte) 0x84, (byte) 0xDE, (byte) 0x21, (byte) 0x9A, (byte) 0xDC,
            (byte) 0xDB, (byte) 0x22, (byte) 0x36, (byte) 0xB0, (byte) 0xD9, (byte) 0x32, (byte) 0xB1, (byte) 0x5C,
            (byte) 0x5C, (byte) 0xF6, (byte) 0xDE, (byte) 0x7A, (byte) 0xAD, (byte) 0x1D, (byte) 0x8A, (byte) 0x60,
            (byte) 0x5D, (byte) 0x8C, (byte) 0x11, (byte) 0xB7, (byte) 0xAF, (byte) 0x2C, (byte) 0x41, (byte) 0x91
    };

    private static final byte[] UA_DET = Arrays.copyOfRange(UA_LINK_SAM, 9, 25);
    private static final byte[] UA_HI = Arrays.copyOfRange(UA_LINK_SAM, 25, 57);

    private DRIPLinkObject parseUaLink() {
        ByteBuffer buf = ByteBuffer.wrap(UA_LINK_SAM).order(ByteOrder.LITTLE_ENDIAN);
        buf.get(); // SAM type, consumed by handleSAMMessage before handleLink
        return new DRIPLinkObject(buf);
    }

    @Test
    public void detHashVerifiesWithRfc9374ContextId() {
        assertTrue(DRIPDataManager.verifyDETHashLocal(UA_DET, UA_HI));
    }

    @Test
    public void detHashRejectsTamperedKey() {
        byte[] tampered = UA_HI.clone();
        tampered[0] ^= 1;
        assertFalse(DRIPDataManager.verifyDETHashLocal(UA_DET, tampered));
    }

    @Test
    public void linkFieldsParse() {
        DRIPLinkObject link = parseUaLink();
        assertArrayEquals(UA_DET, link.childDET);
        assertArrayEquals(UA_HI, link.childHI);
    }

    @Test
    public void linkSignatureVerifiesWithParentKey() {
        DRIPLinkObject link = parseUaLink();
        link.verifySignature(HDA_HI);
        assertTrue(link.isVerified);
    }

    @Test
    public void linkSignatureRejectsChildKey() {
        DRIPLinkObject link = parseUaLink();
        link.verifySignature(link.childHI);
        assertFalse(link.isVerified);
    }
}
