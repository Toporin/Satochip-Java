package org.satochip.client.seedkeeper;

import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;

import static org.junit.Assert.*;

public class SeedkeeperPasswordLabelTest {

    @Test
    public void encodeDecodeRoundTrip() {
        SeedkeeperPasswordLabel label = new SeedkeeperPasswordLabel("Mail", "alice@example.com", "example.com");
        byte[] bytes = label.encode();
        assertEquals("044d61696c" + "11616c696365406578616d706c652e636f6d" + "0b6578616d706c652e636f6d",
                Hex.toHexString(bytes));
        SeedkeeperPasswordLabel decoded = SeedkeeperPasswordLabel.decode(bytes);
        assertEquals("Mail", decoded.descriptor);
        assertEquals("alice@example.com", decoded.login);
        assertEquals("example.com", decoded.url);
        assertEquals("Mail|alice@example.com|example.com", decoded.toDisplayString());
    }

    @Test
    public void emptyFieldsAreKept() {
        byte[] bytes = new SeedkeeperPasswordLabel("", "bob", null).encode();
        assertArrayEquals(Hex.decode("0003626f6200"), bytes);
        SeedkeeperPasswordLabel decoded = SeedkeeperPasswordLabel.decode(bytes);
        assertEquals("", decoded.descriptor);
        assertEquals("bob", decoded.login);
        assertEquals("", decoded.url);
        assertEquals("bob", decoded.toDisplayString());
    }

    @Test(expected = IllegalArgumentException.class)
    public void allFieldsEmptyIsRejected() {
        new SeedkeeperPasswordLabel("", "", "").encode();
    }

    @Test
    public void maxLabelSize() {
        // 3 size bytes + 124 bytes of text = 127 bytes
        String text = new String(new char[124]).replace('\0', 'a');
        assertEquals(127, new SeedkeeperPasswordLabel(text, "", "").encode().length);
        try {
            new SeedkeeperPasswordLabel(text + "a", "", "").encode();
            fail("label over 127 bytes must be rejected");
        } catch (IllegalArgumentException expected) {
        }
    }

    @Test
    public void malformedLabelsAreRejected() {
        String[] malformed = {
                "",               // truncated before descriptor
                "0161",           // truncated before login
                "05616263",       // descriptor overruns
                "00000000",       // trailing bytes
                "01990000",       // descriptor is not valid UTF-8
        };
        for (String hex : malformed) {
            try {
                SeedkeeperPasswordLabel.decode(Hex.decode(hex));
                fail("malformed label must be rejected: " + hex);
            } catch (IllegalArgumentException expected) {
            }
        }
    }

    @Test
    public void isPasswordWithLabelMeta() {
        assertTrue(SeedkeeperPasswordLabel.isPasswordWithLabelMeta(SeedkeeperSecretType.PASSWORD, (byte) 0x01));
        assertFalse(SeedkeeperPasswordLabel.isPasswordWithLabelMeta(SeedkeeperSecretType.PASSWORD, (byte) 0x00));
        assertFalse(SeedkeeperPasswordLabel.isPasswordWithLabelMeta(SeedkeeperSecretType.DATA, (byte) 0x01));
    }
}
