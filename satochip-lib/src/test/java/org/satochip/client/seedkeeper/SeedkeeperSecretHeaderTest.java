package org.satochip.client.seedkeeper;

import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;

import java.util.Arrays;

import static org.junit.Assert.*;

public class SeedkeeperSecretHeaderTest {

    // card response to a list/export header request:
    // sid(2) | type | origin | export_rights | nb_export_plain | nb_export_enc | use_counter |
    // fingerprint(4) | subtype | rfu2 | label_size | label
    private static byte[] response(String typeSubtype, String labelHex) {
        byte[] label = Hex.decode(labelHex);
        String type = typeSubtype.substring(0, 2);
        String subtype = typeSubtype.substring(2, 4);
        return Hex.decode("0007" + type + "01" + "01" + "00" + "00" + "00" + "a1b2c3d4" + subtype + "00"
                + String.format("%02x", label.length) + labelHex);
    }

    @Test
    public void binaryLabelSurvivesRoundTrip() throws Exception {
        // credit card label: descriptor "", name "", first digits "9999", last digits "9999" (not valid UTF-8)
        String labelHex = "0000029999029999";
        byte[] response = response("c200", labelHex);
        SeedkeeperSecretHeader header = new SeedkeeperSecretHeader(response);
        assertEquals(7, header.sid);
        assertEquals(SeedkeeperSecretType.CREDIT_CARD, header.type);
        assertArrayEquals(Hex.decode(labelHex), header.labelBytes);
        // header bytes sent on import are the response without sid, rfu2 is always 0
        assertArrayEquals(Arrays.copyOfRange(response, 2, response.length), header.getHeaderBytes());
    }

    @Test
    public void passwordLabelWithMetaIsDisplayedJoined() throws Exception {
        byte[] labelBytes = new SeedkeeperPasswordLabel("Mail", "alice", "").encode();
        SeedkeeperSecretHeader header = new SeedkeeperSecretHeader(response("9001", Hex.toHexString(labelBytes)));
        assertEquals("Mail|alice", header.label);
        assertArrayEquals(labelBytes, header.labelBytes);
    }

    @Test
    public void legacyPasswordLabelIsPlainText() throws Exception {
        SeedkeeperSecretHeader header = new SeedkeeperSecretHeader(response("9000", Hex.toHexString("My label".getBytes("UTF-8"))));
        assertEquals("My label", header.label);
    }

    @Test
    public void malformedPasswordLabelFallsBackToText() throws Exception {
        SeedkeeperSecretHeader header = new SeedkeeperSecretHeader(response("9001", Hex.toHexString("abc".getBytes("UTF-8"))));
        assertEquals("abc", header.label);
    }

    @Test
    public void stringConstructorEncodesLabel() {
        SeedkeeperSecretHeader header = new SeedkeeperSecretHeader(0, SeedkeeperSecretType.DATA, (byte) 0,
                SeedkeeperSecretOrigin.PLAIN_IMPORT, SeedkeeperExportRights.EXPORT_PLAINTEXT_ALLOWED,
                (byte) 0, (byte) 0, (byte) 0, Hex.decode("00000000"), "é");
        assertArrayEquals(Hex.decode("c3a9"), header.labelBytes);
        assertEquals("é", header.label);
    }

    @Test
    public void longLabelSizeIsUnsigned() throws Exception {
        // 127-byte label: the size byte must not be read as a negative number
        byte[] label = new byte[127];
        Arrays.fill(label, (byte) 'a');
        SeedkeeperSecretHeader header = new SeedkeeperSecretHeader(response("c000", Hex.toHexString(label)));
        assertEquals(127, header.labelBytes.length);
    }

    @Test(expected = IllegalArgumentException.class)
    public void labelOver127BytesIsRejected() {
        new SeedkeeperSecretHeader(0, SeedkeeperSecretType.DATA, (byte) 0,
                SeedkeeperSecretOrigin.PLAIN_IMPORT, SeedkeeperExportRights.EXPORT_PLAINTEXT_ALLOWED,
                (byte) 0, (byte) 0, (byte) 0, Hex.decode("00000000"), new byte[128]);
    }
}
