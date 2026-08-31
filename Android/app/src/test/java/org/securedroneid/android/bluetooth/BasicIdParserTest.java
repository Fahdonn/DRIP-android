package org.securedroneid.android.bluetooth;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

import org.junit.Test;
import org.securedroneid.android.Constants;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Basic ID payload after the message header byte:
 * [idType/uaType (1)] [UAS ID field (20)] [reserved (3)].
 * For idType 4 (Specific Session ID) the UAS ID field is
 * [SSI Type (1)] [DET (16)] [padding (3)] per RFC 9374 section 4.
 */
public class BasicIdParserTest {

    private static final byte[] DET = {
            0x20, 0x01, 0x00, 0x38, 0x00, 0x00, 0x00, 0x05,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17
    };

    private byte[] parse(int idTypeUaType, byte[] uasIdField) {
        ByteBuffer buf = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        buf.put((byte) idTypeUaType);
        buf.put(uasIdField);
        buf.rewind();
        return SecureDroneIdParser.parseBasicId(buf).uasId;
    }

    @Test
    public void ssiPrefixedDetIsExtractedAtOffsetOne() {
        byte[] field = new byte[Constants.MAX_ID_BYTE_SIZE];
        field[0] = Constants.SSI_TYPE_IETF_DET;
        System.arraycopy(DET, 0, field, 1, Constants.DET_SIZE);
        assertArrayEquals(DET, parse(0x42, field));
    }

    @Test
    public void rawDetIsExtractedAtOffsetZero() {
        byte[] field = new byte[Constants.MAX_ID_BYTE_SIZE];
        System.arraycopy(DET, 0, field, 0, Constants.DET_SIZE);
        assertArrayEquals(DET, parse(0x42, field));
    }

    @Test
    public void serialNumberKeepsFullTwentyByteField() {
        byte[] field = "220419".getBytes();
        byte[] padded = new byte[Constants.MAX_ID_BYTE_SIZE];
        System.arraycopy(field, 0, padded, 0, field.length);
        byte[] uasId = parse(0x12, padded); // idType 1, uaType 2
        assertEquals(Constants.MAX_ID_BYTE_SIZE, uasId.length);
        assertArrayEquals(padded, uasId);
    }
}
