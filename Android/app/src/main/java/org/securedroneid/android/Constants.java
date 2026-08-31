/*
 * Copyright (C) 2019 Intel Corporation
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */
package org.securedroneid.android;

public class Constants {
    public static final int REQUEST_ENABLE_BT = 1;
    public static final int FINE_LOCATION_PERMISSION_REQUEST_CODE = 2;
    public static final int REQUEST_ENABLE_WIFI = 3;
    public static final int REQUEST_BLUETOOTH_PERMISSION_SCAN = 4;
    public static final int REQUEST_BLUETOOTH_PERMISSION_CONNECT = 5;
    public static final int REQUEST_NEARBY_WIFI_DEVICES_PERMISSION = 6;

    public static final String DELIM = ",";

    public static final int MAX_ID_BYTE_SIZE = 20;
    public static final int MAX_STRING_BYTE_SIZE = 23;
    public static final int MAX_AUTH_DATA_PAGES = 16;
    public static final int MAX_AUTH_PAGE_ZERO_SIZE = 17;
    public static final int MAX_AUTH_PAGE_NON_ZERO_SIZE = 23;
    public static final int MAX_AUTH_DATA = MAX_AUTH_PAGE_ZERO_SIZE + (MAX_AUTH_DATA_PAGES - 1) * MAX_AUTH_PAGE_NON_ZERO_SIZE;
    public static final int MAX_MESSAGE_SIZE = 25;
    public static final int MAX_MESSAGES_IN_PACK = 9;
    public static final int MAX_MESSAGE_PACK_SIZE = MAX_MESSAGE_SIZE * MAX_MESSAGES_IN_PACK;

    // Public recursive resolver; DETs live in the public DNS tree (IANA-registered
    // DRIP prefix), reverse under ip6.arpa
    public static final String DNS_SERVER = "1.1.1.1";

    // Master switch for DNSSEC validation. When false, the app resolves without a validating
    // resolver so a DNSSEC/trust-anchor problem can never block lookups.
    public static final boolean DNSSEC_VALIDATION_ENABLED = true;

    // IANA root zone trust anchors (KSK-2017 tag 20326 and KSK-2024 tag 38696, both live
    // during the root rollover); validate the whole public tree. Source:
    // https://data.iana.org/root-anchors/root-anchors.xml
    public static final String DNSSEC_TRUST_ANCHORS =
        ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n"
        + ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16\n";

    // draft-ietf-drip-registries: RR type carrying the DET endorsement certificate at the
    // DET's ip6.arpa name; its Ed25519 SubjectPublicKeyInfo is the entity's HI
    public static final int DNS_RR_DET_CERT = 67;

/* The continued development of the relevant standards is reflected in the remote ID protocol
 * version number that is transmitted in the header of each drone ID message.
 *
 * The following protocol versions have been in use:
 * 0. ASTM F3411-19. Published Feb 14, 2020. https://www.astm.org/f3411-19.html
 * 1. ASD-STAN prEN 4709-002 P1. Published 31-Oct-2021.
 *    http://asd-stan.org/downloads/asd-stan-pren-4709-002-p1/
 *
 *    ASTM F3411 v1.1 draft sent for first ballot round autumn 2021
 *
 * 2. ASTM F3411 v1.1 draft sent for second ballot round Q1 2022. (ASTM F3411-22 ?)
 *    The delta to protocol version 1 is small:
 *    - New enum values:
 *      LocationData.StatusEnum.Remote_ID_System_Failure
 *      SelfIdData.descriptionTypeEnum.Emergency,
 *      SelfIdData.descriptionTypeEnum.Extended_Status,
 *    - New Timestamp field in the System message
 *
 * Since the strategy of the standardization for drone ID has been to not break backwards
 * compatibility when adding new functionality, this implementation allows decoding messages
 * with a higher version number than defined below. It is assumed that newer versions can be
 * decoded but some data elements might be missing in the output. The message version displayed
 * in the detailed info view will be drawn with red color in this case. */
    public static final int MAX_MSG_VERSION = 2;
    public static int DET_SIZE = 16;
    public static int HI_SIZE = 32;

    // RFC 9374 Table 2: the only HHIT Suite we implement is 5 (EdDSA/cSHAKE128). The suite ID is
    // the low byte of the DET upper64 (byte index 7). Any other value declares different HI/hash
    // algorithms and must be rejected as non-interoperable.
    public static final byte HHIT_SUITE_ID = 0x05;
    public static final int HHIT_SUITE_ID_OFFSET = 7;

    public static int TIMESTAMP_SIZE = 4;
    public static int SIGNATURE_SIZE = 64;
    public static int TIMESTAMP_OFFSET = 1546300800;
    public static int HASH_SIZE = 8;
    public static byte[] CONTEXT_ID = {
                0x00, (byte) 0xB5, (byte) 0xA6, (byte) 0x9C,
                0x79, (byte) 0x5D, (byte) 0xF5, (byte) 0xD5,
                (byte) 0xF0, 0x08, (byte) 0x7F, (byte) 0x56,
                (byte) 0x84, 0x3F, 0x2C, 0x40
    };

}
