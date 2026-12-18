package org.satochip.client.seedkeeper;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.satochip.client.Sha256;

public class SeedkeeperSecretHeader {

    public static final int HEADER_SIZE = 13;

    public int sid;
    public SeedkeeperSecretType type;
    public byte subtype;
    public SeedkeeperSecretOrigin origin;
    public SeedkeeperExportRights exportRights;
    public byte nbExportPlaintext;
    public byte nbExportEncrypted;
    public byte useCounter;
//    public byte rfu2;
    public byte[] fingerprintBytes;
    /**
     * Label for display. For most types this is the UTF-8 decoding of {@link #labelBytes}; for a
     * Password with subtype {@link SeedkeeperPasswordLabel#SUBTYPE_LABEL_WITH_META}, the non-empty
     * fields joined with '|'. Labels of some types (e.g. credit card, identity) are binary, so this
     * string may be lossy: it is never used to build the header sent to the card.
     */
    public String label;
    /** Raw label bytes, as stored on the card. This is the source of truth, see {@link #getHeaderBytes()}. */
    public byte[] labelBytes;

    public SeedkeeperSecretHeader(
            int sid,
            SeedkeeperSecretType type,
            byte subtype,
            SeedkeeperSecretOrigin origin,
            SeedkeeperExportRights exportRights,
            byte nbExportPlaintext,
            byte nbExportEncrypted,
            byte useCounter,
//            byte rfu2,
            byte[] fingerprintBytes,
            String label
    ) {
        this(sid, type, subtype, origin, exportRights, nbExportPlaintext, nbExportEncrypted, useCounter,
                fingerprintBytes, label.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Creates a header with a raw (possibly binary) label.
     *
     * @param labelBytes the label bytes, at most 127 bytes
     */
    public SeedkeeperSecretHeader(
            int sid,
            SeedkeeperSecretType type,
            byte subtype,
            SeedkeeperSecretOrigin origin,
            SeedkeeperExportRights exportRights,
            byte nbExportPlaintext,
            byte nbExportEncrypted,
            byte useCounter,
            byte[] fingerprintBytes,
            byte[] labelBytes
    ) {
        if (labelBytes.length > SeedkeeperPasswordLabel.MAX_LABEL_SIZE) {
            throw new IllegalArgumentException("Label too long: " + labelBytes.length + " bytes (max "
                    + SeedkeeperPasswordLabel.MAX_LABEL_SIZE + ")");
        }
        this.sid = sid;
        this.type = type;
        this.subtype = subtype;
        this.origin = origin;
        this.exportRights = exportRights;
        this.nbExportPlaintext = nbExportPlaintext;
        this.nbExportEncrypted = nbExportEncrypted;
        this.useCounter = useCounter;
//        this.rfu2 = rfu2;
        this.fingerprintBytes = fingerprintBytes;
        this.labelBytes = labelBytes.clone();
        this.label = displayLabel(type, subtype, this.labelBytes);
    }

    public SeedkeeperSecretHeader(byte[] response) throws Exception {
        int responseLength = response.length;
        if (responseLength < SeedkeeperSecretHeader.HEADER_SIZE + 2) {
            throw new Exception("wrongResponseLength: " + responseLength + " " + SeedkeeperSecretHeader.HEADER_SIZE + 2);
        }

        int offset = 0;
        sid = 256 * (response[0] & 0xFF) + (response[1] & 0xFF);
        type = SeedkeeperSecretType.fromRawValue(response[2]);
        subtype = response[12];
        origin = SeedkeeperSecretOrigin.fromRawValue(response[3]);
        exportRights = SeedkeeperExportRights.fromRawValue(response[4]);
        nbExportPlaintext = response[5];
        nbExportEncrypted = response[6];
        useCounter = response[7];
        fingerprintBytes = Arrays.copyOfRange(response, 8, 12);
//        rfu2 = response[13];
        int labelSize = response[14] & 0xFF;
        if (responseLength < SeedkeeperSecretHeader.HEADER_SIZE + 2 + labelSize) {
            throw new Exception("wrongResponseLength: " + responseLength + " " + SeedkeeperSecretHeader.HEADER_SIZE + 2 + labelSize);
        }
        labelBytes = Arrays.copyOfRange(response, 15, 15 + labelSize);
        label = displayLabel(type, subtype, labelBytes);
    }

    /**
     * Builds the display string of a label.
     * The dispatch must be on type/subtype: the size bytes of a structured label are valid ASCII,
     * so a plain UTF-8 decoding would not fail on it.
     */
    private static String displayLabel(SeedkeeperSecretType type, byte subtype, byte[] labelBytes) {
        if (SeedkeeperPasswordLabel.isPasswordWithLabelMeta(type, subtype)) {
            try {
                return SeedkeeperPasswordLabel.decode(labelBytes).toDisplayString();
            } catch (IllegalArgumentException e) {
                // malformed structured label: show it as plain text below
            }
        }
        return new String(labelBytes, StandardCharsets.UTF_8);
    }

    /**
     * Header bytes as sent to the card on import. The label comes from {@link #labelBytes}
     * (not from {@link #label}), so binary labels and encrypted backups are kept byte for byte.
     */
    public byte[] getHeaderBytes() {
        byte labelSize = (byte) labelBytes.length;
        byte[] headerBytes = new byte[] {
                type.getValue(),
                origin.getValue(),
                exportRights.getValue(),
                nbExportPlaintext,
                nbExportEncrypted,
                useCounter
        };

        byte[] result = new byte[headerBytes.length + fingerprintBytes.length + 3 + labelBytes.length];
        int index = 0;

        System.arraycopy(headerBytes, 0, result, index, headerBytes.length);
        index += headerBytes.length;
        System.arraycopy(fingerprintBytes, 0, result, index, fingerprintBytes.length);
        index += fingerprintBytes.length;
        result[index++] = subtype;
        result[index++] = 0; //rfu2 not used
        result[index++] = labelSize;
        System.arraycopy(labelBytes, 0, result, index, labelBytes.length);

        return result;
    }

    public static byte[] getFingerprintBytes(byte[] secretBytes) {
        byte[] secretHash = Sha256.hash(secretBytes);
        return Arrays.copyOfRange(secretHash, 0, 4);
    }
}

