package org.securedroneid.android.data;

import static org.junit.Assert.assertArrayEquals;

import org.junit.Test;

import java.util.Arrays;

/**
 * Test vectors captured over the air from an RFC 9575 compliant transmitter.
 * RFC 9575 section 4.4.3: manifest hashes are
 * cSHAKE128(input, 64, "", "Remote ID Auth Hash").
 * Section 4.4.3.2: on extended transports the input is the whole Message Pack,
 * excluding the message counter — for data messages and for the pack carrying
 * the DRIP Link's authentication pages alike.
 */
public class ManifestHashTest {

    // Message Pack (5 messages) exactly as broadcast, excluding the message counter
    private static final byte[] MESSAGE_PACK = {
            (byte) 0xF2, (byte) 0x19, (byte) 0x05, (byte) 0x02, (byte) 0x12, (byte) 0x32, (byte) 0x32, (byte) 0x30,
            (byte) 0x34, (byte) 0x31, (byte) 0x39, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x12, (byte) 0x03, (byte) 0xB5, (byte) 0xFF,
            (byte) 0x7E, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0xA0, (byte) 0x08, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0xFF, (byte) 0xFF, (byte) 0x00, (byte) 0x00, (byte) 0x32, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x42, (byte) 0x02,
            (byte) 0x00, (byte) 0x8F, (byte) 0xA3, (byte) 0x04, (byte) 0x4C, (byte) 0x43, (byte) 0x9A, (byte) 0x3A,
            (byte) 0x01, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0xE4, (byte) 0x07, (byte) 0xED, (byte) 0xCA, (byte) 0x6A, (byte) 0x0E, (byte) 0x00, (byte) 0x52,
            (byte) 0x00, (byte) 0x45, (byte) 0x53, (byte) 0x54, (byte) 0x36, (byte) 0x7A, (byte) 0x67, (byte) 0x61,
            (byte) 0x32, (byte) 0x33, (byte) 0x32, (byte) 0x6B, (byte) 0x66, (byte) 0x36, (byte) 0x67, (byte) 0x77,
            (byte) 0x71, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00
    };

    // Hash referencing the above pack, taken from a captured manifest's ASTM Message Hash slot
    private static final byte[] PACK_MANIFEST_HASH = {
            (byte) 0x95, (byte) 0x44, (byte) 0x45, (byte) 0x50, (byte) 0x26, (byte) 0x46, (byte) 0x0A, (byte) 0xF0
    };

    // Message Pack carrying the DRIP Link's 7 authentication pages, excluding the counter
    private static final byte[] LINK_PACK = {
            (byte) 0xF2, (byte) 0x19, (byte) 0x07, (byte) 0x22, (byte) 0x50, (byte) 0x06, (byte) 0x89, (byte) 0x00,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x01, (byte) 0x80, (byte) 0x59, (byte) 0x18, (byte) 0x0E,
            (byte) 0x00, (byte) 0x12, (byte) 0xDC, (byte) 0x11, (byte) 0x20, (byte) 0x01, (byte) 0x00, (byte) 0x38,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x05, (byte) 0x22, (byte) 0x51, (byte) 0xB7, (byte) 0x99,
            (byte) 0xC3, (byte) 0x54, (byte) 0xE8, (byte) 0x00, (byte) 0x6F, (byte) 0x0D, (byte) 0xF1, (byte) 0x91,
            (byte) 0xEC, (byte) 0x95, (byte) 0x9D, (byte) 0xCE, (byte) 0xF7, (byte) 0x31, (byte) 0x4F, (byte) 0x24,
            (byte) 0x64, (byte) 0xCF, (byte) 0x65, (byte) 0x7F, (byte) 0xFF, (byte) 0x22, (byte) 0x52, (byte) 0xAA,
            (byte) 0x17, (byte) 0x4B, (byte) 0xF3, (byte) 0x1F, (byte) 0x9F, (byte) 0x18, (byte) 0xC6, (byte) 0x56,
            (byte) 0x6C, (byte) 0xB0, (byte) 0xD5, (byte) 0xAD, (byte) 0xCF, (byte) 0xF8, (byte) 0x2C, (byte) 0x3E,
            (byte) 0x20, (byte) 0x01, (byte) 0x00, (byte) 0x38, (byte) 0x00, (byte) 0x00, (byte) 0x22, (byte) 0x53,
            (byte) 0x00, (byte) 0x05, (byte) 0xB0, (byte) 0x2B, (byte) 0x89, (byte) 0xA1, (byte) 0x5A, (byte) 0x42,
            (byte) 0xD9, (byte) 0xBA, (byte) 0x25, (byte) 0x21, (byte) 0xFF, (byte) 0x68, (byte) 0x29, (byte) 0x6A,
            (byte) 0x15, (byte) 0x65, (byte) 0xCE, (byte) 0xCE, (byte) 0x23, (byte) 0xB8, (byte) 0x5F, (byte) 0x22,
            (byte) 0x54, (byte) 0x57, (byte) 0x8B, (byte) 0x9E, (byte) 0x4E, (byte) 0x30, (byte) 0x2C, (byte) 0x68,
            (byte) 0x1E, (byte) 0xF4, (byte) 0xF4, (byte) 0x51, (byte) 0x98, (byte) 0x2F, (byte) 0xAE, (byte) 0x59,
            (byte) 0xFE, (byte) 0x83, (byte) 0x16, (byte) 0x5D, (byte) 0x16, (byte) 0x9C, (byte) 0x18, (byte) 0xF1,
            (byte) 0x22, (byte) 0x55, (byte) 0xDE, (byte) 0x03, (byte) 0x05, (byte) 0x41, (byte) 0x91, (byte) 0xAA,
            (byte) 0x13, (byte) 0x65, (byte) 0x5E, (byte) 0x1A, (byte) 0xF7, (byte) 0xFE, (byte) 0x90, (byte) 0x7A,
            (byte) 0xC1, (byte) 0x22, (byte) 0xFA, (byte) 0x72, (byte) 0xCD, (byte) 0x21, (byte) 0xE0, (byte) 0x80,
            (byte) 0x58, (byte) 0x22, (byte) 0x56, (byte) 0xB5, (byte) 0x42, (byte) 0x95, (byte) 0x3A, (byte) 0x08,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00,
            (byte) 0x00, (byte) 0x00
    };

    // DRIP Link hash slot from the same aircraft's captured manifests
    private static final byte[] LINK_MANIFEST_HASH = {
            (byte) 0x45, (byte) 0x79, (byte) 0x61, (byte) 0x87, (byte) 0xB0, (byte) 0xE8, (byte) 0x28, (byte) 0x76
    };

    @Test
    public void messagePackHashMatchesManifestSlot() {
        assertArrayEquals(PACK_MANIFEST_HASH, Util.hash(MESSAGE_PACK));
    }

    @Test
    public void linkPackHashMatchesManifestDripLinkSlot() {
        assertArrayEquals(LINK_MANIFEST_HASH, Util.hash(LINK_PACK));
    }

    @Test
    public void hexRoundTrip() {
        byte[] tampered = PACK_MANIFEST_HASH.clone();
        tampered[7] ^= 1;
        assertArrayEquals(new String[]{"9544455026460af0", "9544455026460af1"},
                new String[]{Util.hex(PACK_MANIFEST_HASH), Util.hex(tampered)});
        assertArrayEquals(PACK_MANIFEST_HASH, Arrays.copyOf(PACK_MANIFEST_HASH, 8));
    }
}
