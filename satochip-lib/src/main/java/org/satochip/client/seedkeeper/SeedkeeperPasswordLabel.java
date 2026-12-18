package org.satochip.client.seedkeeper;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Structured label of a Password secret ({@link SeedkeeperSecretType#PASSWORD}) with subtype
 * {@link #SUBTYPE_LABEL_WITH_META}.
 *
 * <p>The login and url are stored in the secret header label instead of the secret, so that they can
 * be listed without exporting the secret. The label format is:</p>
 * <pre>
 * [descriptor_size(1b) | descriptor | login_size(1b) | login | url_size(1b) | url]
 * </pre>
 * <p>Each field is UTF-8 encoded and may be empty, but not all of them. The whole label, size bytes
 * included, must not exceed {@link #MAX_LABEL_SIZE} bytes. The secret then only holds
 * {@code [password_size(1b) | password]}.</p>
 *
 * <p>Same format as pysatochip {@code encode_password_label} / {@code decode_password_label}.</p>
 */
public class SeedkeeperPasswordLabel {

    /** Legacy password format: label is free text, secret is [password | login | url]. */
    public static final byte SUBTYPE_DEFAULT = (byte) 0x00;
    /** Password format with descriptor, login and url in the label. */
    public static final byte SUBTYPE_LABEL_WITH_META = (byte) 0x01;
    /** Maximum size of a secret label, in bytes. */
    public static final int MAX_LABEL_SIZE = 127;

    public final String descriptor;
    public final String login;
    public final String url;

    public SeedkeeperPasswordLabel(String descriptor, String login, String url) {
        this.descriptor = descriptor == null ? "" : descriptor;
        this.login = login == null ? "" : login;
        this.url = url == null ? "" : url;
    }

    /**
     * Encodes the label.
     *
     * @return the label bytes
     * @throws IllegalArgumentException if all fields are empty or the label exceeds {@link #MAX_LABEL_SIZE} bytes
     */
    public byte[] encode() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int textSize = 0;
        for (String field : new String[]{descriptor, login, url}) {
            byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
            if (bytes.length > MAX_LABEL_SIZE) {
                throw new IllegalArgumentException("Password label too long: field of " + bytes.length + " bytes");
            }
            out.write(bytes.length);
            out.write(bytes, 0, bytes.length);
            textSize += bytes.length;
        }
        if (textSize == 0) {
            throw new IllegalArgumentException("Password label: at least one of descriptor, login or url must be set");
        }
        byte[] label = out.toByteArray();
        if (label.length > MAX_LABEL_SIZE) {
            throw new IllegalArgumentException("Password label too long: " + label.length + " bytes (max " + MAX_LABEL_SIZE + ")");
        }
        return label;
    }

    /**
     * Decodes a label built by {@link #encode()}.
     *
     * <p>Strict on purpose: fails if a size overruns the label, bytes remain after the url, or a
     * field is not valid UTF-8.</p>
     *
     * @param label the raw label bytes
     * @return the decoded label
     * @throws IllegalArgumentException if the label is malformed
     */
    public static SeedkeeperPasswordLabel decode(byte[] label) {
        String[] names = {"descriptor", "login", "url"};
        List<String> fields = new ArrayList<>();
        int offset = 0;
        for (String name : names) {
            if (offset >= label.length) {
                throw new IllegalArgumentException("Password label truncated before field '" + name + "'");
            }
            int size = label[offset] & 0xFF;
            offset++;
            if (offset + size > label.length) {
                throw new IllegalArgumentException("Password label field '" + name + "' overruns the label");
            }
            try {
                fields.add(StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(label, offset, size))
                        .toString());
            } catch (CharacterCodingException e) {
                throw new IllegalArgumentException("Password label field '" + name + "' is not valid UTF-8");
            }
            offset += size;
        }
        if (offset != label.length) {
            throw new IllegalArgumentException("Password label has trailing bytes");
        }
        return new SeedkeeperPasswordLabel(fields.get(0), fields.get(1), fields.get(2));
    }

    /**
     * @return true if a secret of this type and subtype has a structured password label
     */
    public static boolean isPasswordWithLabelMeta(SeedkeeperSecretType type, byte subtype) {
        return type == SeedkeeperSecretType.PASSWORD && subtype == SUBTYPE_LABEL_WITH_META;
    }

    /**
     * @return the non-empty fields joined with '|', for display only (cannot be split back reliably)
     */
    public String toDisplayString() {
        StringBuilder sb = new StringBuilder();
        for (String field : new String[]{descriptor, login, url}) {
            if (!field.isEmpty()) {
                if (sb.length() > 0) {
                    sb.append('|');
                }
                sb.append(field);
            }
        }
        return sb.toString();
    }
}
