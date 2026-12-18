package org.satochip.client;

import org.bouncycastle.crypto.digests.RIPEMD160Digest;
import org.satochip.client.satocash.*;
import org.satochip.client.seedkeeper.*;
import org.satochip.io.*;
import org.bouncycastle.util.encoders.Hex;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.*;
import java.util.logging.Logger;
import java.util.logging.Level;
import java.io.IOException;
import java.io.InputStream;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.PublicKey;

import static org.satochip.client.Constants.*;

/**
 * Command set for communicating with Satochip, SeedKeeper, and Satodime applets.
 *
 * <p>This class provides a comprehensive interface for sending APDU commands to the smart card
 * applets. Each method corresponds to specific APDU commands as defined in the application
 * documentation. The class handles secure channel communication, PIN management, BIP32 operations,
 * and various cryptographic functions.</p>
 *
 * <p>Key features include:</p>
 * <ul>
 *   <li>Automatic secure channel establishment and management</li>
 *   <li>PIN verification and management</li>
 *   <li>BIP32 hierarchical deterministic wallet operations</li>
 *   <li>Digital signature generation and verification</li>
 *   <li>PKI certificate management</li>
 *   <li>Satodime key management operations</li>
 *   <li>SeedKeeper secret storage operations</li>
 * </ul>
 *
 * <p>Example usage:</p>
 * <pre>{@code
 * CardChannel channel = new MyCardChannel();
 * SatochipCommandSet commandSet = new SatochipCommandSet(channel);
 *
 * // Select the applet
 * APDUResponse response = commandSet.cardSelect();
 *
 * // Verify PIN
 * byte[] pin = "123456".getBytes();
 * commandSet.cardVerifyPIN(pin);
 *
 * // Get extended key
 * byte[][] keyData = commandSet.cardBip32GetExtendedKey("m/44'/0'/0'/0/0");
 * }</pre>
 *
 * @author Satochip Team
 * @see CardChannel
 * @see APDUCommand
 * @see APDUResponse
 */
public class SatochipCommandSet {

    private static final Logger logger = Logger.getLogger("org.satochip.client");

    private final CardChannel apduChannel;
    private SecureChannelSession secureChannel;
    private ApplicationStatus status;
    private SatochipParser parser = null;

    private byte[] pin0 = null;
    private List<byte[]> possibleAuthentikeys = new ArrayList<byte[]>();
    private byte[] authentikey = null;
    private String authentikeyHex = null;
    private String defaultBip32path = null;
    private byte[] extendedKey = null;
    private byte[] extendedChaincode = null;
    private String extendedKeyHex = null;
    private byte[] extendedPrivKey = null;
    private String extendedPrivKeyHex = null;

    // Satodime, SeedKeeper or Satochip?
    private String cardType = null;
    private String certPem = null; // PEM certificate of device, if any

    // satodime
    SatodimeStatus satodimeStatus = null;

    public static final byte[] SATOCHIP_AID = Hex.decode("5361746f43686970"); //SatoChip
    public static final byte[] SEEDKEEPER_AID = Hex.decode("536565644b6565706572"); //SeedKeeper
    public static final byte[] SATODIME_AID = Hex.decode("5361746f44696d65"); //SatoDime
    public static final byte[] SATOCASH_AID = Hex.decode("5361746f63617368"); //Satocash

    /**
     * Creates a new SatochipCommandSet instance with the specified APDU channel.
     *
     * <p>This constructor initializes all necessary components including the secure channel
     * session, parser, and Satodime status.</p>
     *
     * <p>The constructor does not touch the level of the {@code org.satochip.client} logger, so the
     * level chosen by the application (through {@code java.util.logging} configuration or
     * {@link #setLoggerLevel(Level)}) is kept across instances. Routine messages are logged at
     * {@code FINE} and below, so they are hidden by the default {@code INFO} threshold.</p>
     *
     * @param apduChannel the APDU channel for communication with the smart card.
     *                   Must not be null and should be properly connected.
     * @throws NullPointerException if apduChannel is null
     * @see CardChannel
     * @see SecureChannelSession
     * @see SatochipParser
     */
    public SatochipCommandSet(CardChannel apduChannel) {
        this.apduChannel = apduChannel;
        this.secureChannel = new SecureChannelSession();
        this.parser = new SatochipParser();
        this.satodimeStatus = new SatodimeStatus();
    }

    /**
     * Sets the level of the {@code org.satochip.client} logger, shared by all instances, using a
     * string identifier.
     *
     * <p>Accepted values (case-insensitive):</p>
     * <ul>
     *   <li>"debug" - routine operations and card status ({@code FINE})</li>
     *   <li>any {@link Level} name or value: "off", "severe", "warning", "info", "config", "fine",
     *       "finer", "finest", "all"</li>
     * </ul>
     *
     * <p>Any unrecognized level defaults to WARNING.</p>
     *
     * <p>The library never logs secrets (PIN, PUK, seeds, private keys, SeedKeeper secrets) nor
     * personal data (card or secret labels), whatever the level. Note that with
     * {@code java.util.logging}, a record must also pass the level of the handler to be published:
     * the default console handler of a desktop JVM stops at {@code INFO}.</p>
     *
     * @param level the logging level as a string (e.g. "debug", "info", "warning")
     * @see #setLoggerLevel(Level)
     */
    public void setLoggerLevel(String level) {
        Level parsed;
        if (level == null) {
            parsed = Level.WARNING;
        } else if (level.equalsIgnoreCase("debug")) {
            parsed = Level.FINE;
        } else {
            try {
                parsed = Level.parse(level.toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                parsed = Level.WARNING;
            }
        }
        logger.setLevel(parsed);
    }

    /**
     * Sets the logging level using a java.util.logging.Level object.
     *
     * <p>This method provides more granular control over logging levels
     * compared to the string-based version.</p>
     *
     * @param level the logging level to set
     * @see Level
     * @see #setLoggerLevel(String)
     */
    public void setLoggerLevel(Level level) {
        logger.setLevel(level);
    }

    /**
     * Returns the current application status information.
     *
     * <p>The application status contains information about the card's state including
     * setup status, seed initialization, secure channel requirements, and version information.
     * This information is populated after a successful SELECT command.</p>
     *
     * @return the application status object, or null if no successful SELECT command
     *         has been executed using this command set
     * @see ApplicationStatus
     * @see #cardSelect()
     */
    public ApplicationStatus getApplicationStatus() {
        return status;
    }

    /**
     * Returns the type of applet selected on this card: "satochip", "seedkeeper", "satodime",
     * "unknown", or null if no SELECT has been performed yet.
     *
     * @return the applet type, or null before the first successful SELECT
     * @see #cardSelect()
     */
    public String getCardType() {
        return cardType;
    }

    /**
     * Returns the current Satodime status after refreshing it from the card.
     *
     * <p>This method automatically calls {@link #satodimeGetStatus()} to ensure
     * the returned status is current. The status includes information about
     * key slots, unlock counters, and overall Satodime state.</p>
     *
     * @return the current Satodime status
     * @see SatodimeStatus
     * @see #satodimeGetStatus()
     */
    public SatodimeStatus getSatodimeStatus() {
        this.satodimeGetStatus();
        return this.satodimeStatus;
    }

    /**
     * Returns the Satodime unlock secret.
     *
     * <p>The unlock secret is a 20-byte value used to generate unlock codes
     * for various Satodime operations. This secret should be kept confidential
     * as it provides control over the Satodime device.</p>
     *
     * @return the 20-byte unlock secret, or null if not available
     * @see #setSatodimeUnlockSecret(byte[])
     */
    public byte[] getSatodimeUnlockSecret() {
        return this.satodimeStatus.getUnlockSecret();
    }

    /**
     * Sets the Satodime unlock secret.
     *
     * <p>This method stores the unlock secret that will be used for generating
     * unlock codes for Satodime operations. The secret must be exactly 20 bytes.</p>
     *
     * @param unlockSecret the 20-byte unlock secret to set
     * @throws IllegalArgumentException if unlockSecret is not exactly 20 bytes
     * @see #getSatodimeUnlockSecret()
     */
    public void setSatodimeUnlockSecret(byte[] unlockSecret) {
        this.satodimeStatus.setUnlockSecret(unlockSecret);
    }

    /****************************************
     *                AUTHENTIKEY           *
     ****************************************/

    /**
     * Retrieves the device's authentication key (authentikey).
     *
     * <p>The authentikey is a unique public key that identifies the device and is used
     * for authentication purposes. If not already cached, this method will automatically
     * retrieve it from the card using {@link #cardGetAuthentikey()}.</p>
     *
     * @return the 65-byte uncompressed authentication public key
     * @see #cardGetAuthentikey()
     * @see #getAuthentikeyHex()
     */
    public byte[] getAuthentikey() {
        if (authentikey == null) {
            cardGetAuthentikey();
        }
        return authentikey;
    }

    /**
     * Retrieves the device's authentication key as a hexadecimal string.
     *
     * <p>This is a convenience method that returns the authentikey in hexadecimal
     * format. If the authentikey is not cached, it will be retrieved from the card.</p>
     *
     * @return the authentication key as a hexadecimal string
     * @see #getAuthentikey()
     * @see #cardGetAuthentikey()
     */
    public String getAuthentikeyHex() {
        if (authentikeyHex == null) {
            cardGetAuthentikey();
        }
        return authentikeyHex;
    }

    /**
     * Retrieves the BIP32 authentication key from the card.
     *
     * <p>This method uses the BIP32_GET_AUTHENTIKEY command to retrieve the
     * authentication key. This is an alternative method to {@link #getAuthentikey()}
     * that uses a different APDU command.</p>
     *
     * @return the 65-byte uncompressed authentication public key
     * @see #cardBip32GetAuthentikey()
     * @see #getBip32AuthentikeyHex()
     */
    public byte[] getBip32Authentikey() {
        if (authentikey == null) {
            cardBip32GetAuthentikey();
        }
        return authentikey;
    }

    /**
     * Retrieves the BIP32 authentication key as a hexadecimal string.
     *
     * <p>Convenience method that returns the BIP32 authentikey in hexadecimal format.</p>
     *
     * @return the BIP32 authentication key as a hexadecimal string
     * @see #getBip32Authentikey()
     * @see #cardBip32GetAuthentikey()
     */
    public String getBip32AuthentikeyHex() {
        if (authentikeyHex == null) {
            cardBip32GetAuthentikey();
        }
        return authentikeyHex;
    }

    /**
     * Returns the list of possible authentication keys.
     *
     * <p>During secure channel establishment, multiple possible authentication keys
     * may be recovered due to ECDSA signature properties. This method returns all
     * possible candidates.</p>
     *
     * @return list of possible authentication keys (each 65 bytes)
     * @see #cardInitiateSecureChannel()
     */
    public List<byte[]> getPossibleAuthentikeys(){
        return this.possibleAuthentikeys;
    }

    /**
     * Returns the parser instance used for APDU response parsing.
     *
     * <p>The parser handles the conversion of raw APDU response data into
     * structured objects and performs cryptographic operations like signature
     * verification and key recovery.</p>
     *
     * @return the SatochipParser instance
     * @see SatochipParser
     */
    public SatochipParser getParser() {
        return parser;
    }

    /**
     * Sets the default BIP32 derivation path for operations.
     *
     * <p>This path will be used as a default when no specific path is provided
     * to BIP32 operations. The path should be in the format "m/44'/0'/0'/0/0".</p>
     *
     * @param bip32path the default BIP32 path string (e.g., "m/44'/0'/0'/0/0")
     * @see #cardBip32GetExtendedKey()
     */
    public void setDefaultBip32path(String bip32path) {
        defaultBip32path = bip32path;
    }

    /**
     * Sets the secure channel session for this command set.
     *
     * <p>This is typically used internally and should not be called by client code
     * unless implementing custom secure channel handling.</p>
     *
     * @param secureChannel the secure channel session to use
     * @see SecureChannelSession
     */
    protected void setSecureChannel(SecureChannelSession secureChannel) {
        this.secureChannel = secureChannel;
    }

    /*
     * Logging policy: the data field of a command or response may hold secrets (PIN, PUK, seed,
     * private key, SeedKeeper secret, decrypted export) or personal data (card or secret labels),
     * so APDUs are only ever logged through describe(), which prints the header, the lengths and the
     * status word. Routine messages use FINE; WARNING is kept for real problems.
     */

    /** Describes a command for the logs: header and data length, never the data itself. */
    private static String describe(APDUCommand apdu) {
        return String.format("CLA:%02X INS:%02X P1:%02X P2:%02X Lc:%d",
                apdu.getCla(), apdu.getIns(), apdu.getP1(), apdu.getP2(), apdu.getData().length);
    }

    /** Describes a response for the logs: status word and data length, never the data itself. */
    private static String describe(APDUResponse rapdu) {
        return String.format("SW:%04X Le:%d", rapdu.getSw(), rapdu.getData().length);
    }

    /**
     * Transmits an APDU command to the card with automatic secure channel and PIN handling.
     *
     * <p>This method handles the complete APDU transmission process including:</p>
     * <ul>
     *   <li>Automatic status checking and retrieval</li>
     *   <li>Secure channel establishment when required</li>
     *   <li>APDU encryption/decryption for secure commands</li>
     *   <li>Automatic PIN verification when needed</li>
     *   <li>Error handling and retry logic</li>
     * </ul>
     *
     * <p>The method will automatically retry operations in certain error conditions
     * such as uninitialized secure channels or required PIN authentication.</p>
     *
     * @param plainApdu the APDU command to transmit
     * @return the response from the card, decrypted if necessary
     * @throws RuntimeException if communication fails or an unrecoverable error occurs
     * @see APDUCommand
     * @see APDUResponse
     * @see #cardInitiateSecureChannel()
     * @see #cardVerifyPIN()
     */
    public APDUResponse cardTransmit(APDUCommand plainApdu) {

        // we try to transmit the APDU until we receive the answer or we receive an unrecoverable error
        boolean isApduTransmitted = false;
        do {
            try {
                byte[] apduBytes = plainApdu.serialize();
                byte ins = apduBytes[1];
                boolean isEncrypted = false;

                // check if status available
                if (status == null) {
                    APDUCommand statusCapdu = new APDUCommand(0xB0, INS_GET_STATUS, 0x00, 0x00, new byte[0]);
                    APDUResponse statusRapdu = apduChannel.send(statusCapdu);
                    status = new ApplicationStatus(statusRapdu);
                    logger.fine("SATOCHIPLIB: Status cardGetStatus:" + status.toString());
                }

                APDUCommand capdu = null;
                if (status.needsSecureChannel() && (ins != 0xA4) && (ins != 0x81) && (ins != 0x82) && (ins != INS_GET_STATUS)) {

                    if (!secureChannel.initializedSecureChannel()) {
                        cardInitiateSecureChannel();
                        logger.fine("SATOCHIPLIB: secure Channel initiated!");
                    }
                    // encrypt apdu
                    capdu = secureChannel.encrypt_secure_channel(plainApdu);
                    isEncrypted = true;
                } else {
                    // plain adpu
                    capdu = plainApdu;
                }

                APDUResponse rapdu = apduChannel.send(capdu);
                int sw12 = rapdu.getSw();

                // check answer
                if (sw12 == 0x9000) { // ok!
                    if (isEncrypted) {
                        // decrypt
                        rapdu = secureChannel.decrypt_secure_channel(rapdu);
                    }
                    isApduTransmitted = true; // leave loop
                    return rapdu;
                }
                // PIN authentication is required
                else if (sw12 == 0x9C06) {
                    cardVerifyPIN();
                }
                // SecureChannel is not initialized
                else if (sw12 == 0x9C21) {
                    secureChannel.resetSecureChannel();
                } else {
                    // cannot resolve issue at this point
                    isApduTransmitted = true; // leave loop
                    return rapdu;
                }

            } catch (Exception e) {
                logger.warning("SATOCHIPLIB: Exception in cardTransmit: " + e);
                return new APDUResponse(new byte[0], (byte) 0x00, (byte) 0x00); // return empty APDUResponse
            }

        } while (!isApduTransmitted);

        return new APDUResponse(new byte[0], (byte) 0x00, (byte) 0x00); // should not happen
    }

    /**
     * Disconnects from the card and resets internal state.
     *
     * <p>This method cleans up the session by:</p>
     * <ul>
     *   <li>Resetting the secure channel</li>
     *   <li>Clearing the application status</li>
     *   <li>Clearing cached PIN data</li>
     * </ul>
     *
     * <p>This should be called when the card is removed or when the session
     * needs to be terminated.</p>
     */
    public void cardDisconnect() {
        secureChannel.resetSecureChannel();
        status = null;
        pin0 = null;
    }

    /**
     * Selects an applet on the card by trying multiple known AIDs.
     *
     * <p>This method attempts to select applets in the following order:</p>
     * <ol>
     *   <li>Satochip applet</li>
     *   <li>SeedKeeper applet</li>
     *   <li>Satodime applet</li>
     * </ol>
     *
     * <p>The first successfully selected applet determines the card type.</p>
     *
     * @return the APDU response from the successful SELECT command
     * @throws IOException if communication with the card fails
     * @see #cardSelect(String)
     */
    public APDUResponse cardSelect() throws IOException {

        APDUResponse rapdu = cardSelect("satochip");
        if (rapdu.getSw() != 0x9000) {
            rapdu = cardSelect("seedkeeper");
            if (rapdu.getSw() != 0x9000) {
                rapdu = cardSelect("satodime");
                if (rapdu.getSw() != 0x9000) {
                    rapdu = cardSelect("satocash");
                    if (rapdu.getSw() != 0x9000) {
                        this.cardType = "unknown";
                        logger.warning("SATOCHIPLIB: CardSelect: could not select a known applet");
                    }
                }
            }
        }

        return rapdu;
    }

    /**
     * Selects a specific applet type on the card.
     *
     * <p>Supported card types:</p>
     * <ul>
     *   <li>"satochip" - Satochip wallet applet</li>
     *   <li>"seedkeeper" - SeedKeeper secret storage applet</li>
     *   <li>"satodime" - Satodime bearer bond applet</li>
     *   <li>"satocash" - Cashu wallet</li>
     * </ul>
     *
     * @param cardType the type of applet to select
     * @return the APDU response from the SELECT command
     * @throws IOException if communication with the card fails
     * @see #cardSelect()
     */
    public APDUResponse cardSelect(String cardType) throws IOException {

        APDUCommand selectApplet;
        if (cardType.equals("satochip")) {
            selectApplet = new APDUCommand(0x00, 0xA4, 0x04, 0x00, SATOCHIP_AID);
        } else if (cardType.equals("seedkeeper")) {
            selectApplet = new APDUCommand(0x00, 0xA4, 0x04, 0x00, SEEDKEEPER_AID);
        } else if (cardType.equals("satodime")) {
            selectApplet = new APDUCommand(0x00, 0xA4, 0x04, 0x00, SATODIME_AID);
        } else {
            selectApplet = new APDUCommand(0x00, 0xA4, 0x04, 0x00, SATOCASH_AID);
        }

        logger.fine("SATOCHIPLIB: C-APDU cardSelect: " + describe(selectApplet));
        APDUResponse respApdu = apduChannel.send(selectApplet);
        logger.fine("SATOCHIPLIB: R-APDU cardSelect: " + describe(respApdu));

        if (respApdu.getSw() == 0x9000) {
            this.cardType = cardType;
            logger.fine("SATOCHIPLIB: CardSelect: found a " + this.cardType);
        }
        return respApdu;
    }

    /**
     * Retrieves the current status of the applet.
     *
     * <p>The status includes information about:</p>
     * <ul>
     *   <li>Protocol and applet version numbers</li>
     *   <li>Setup completion status</li>
     *   <li>Seed initialization status</li>
     *   <li>Secure channel requirements</li>
     *   <li>2FA status</li>
     *   <li>PIN retry counters</li>
     * </ul>
     *
     * <p>This method updates the internal status object and should be called
     * after significant operations to ensure status is current.</p>
     *
     * @return the APDU response containing status information
     * @see ApplicationStatus
     * @see #getApplicationStatus()
     */
    public APDUResponse cardGetStatus() {
        APDUCommand plainApdu = new APDUCommand(0xB0, INS_GET_STATUS, 0x00, 0x00, new byte[0]);

        logger.fine("SATOCHIPLIB: C-APDU cardGetStatus: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardGetStatus: " + describe(respApdu));

        status = new ApplicationStatus(respApdu);
        logger.fine("SATOCHIPLIB: Status from cardGetStatus:" + status.toString());

        return respApdu;
    }

    /**
     * Initiates a secure channel with the card.
     *
     * <p>This method performs the secure channel establishment process:</p>
     * <ol>
     *   <li>Sends the client's public key to the card</li>
     *   <li>Receives the card's public key and authentication signatures</li>
     *   <li>Performs ECDH key agreement</li>
     *   <li>Derives session encryption and MAC keys</li>
     *   <li>Recovers possible authentication keys</li>
     * </ol>
     *
     * <p>After successful completion, all subsequent commands will be automatically
     * encrypted when required by the applet.</p>
     *
     * @return list of possible authentication keys recovered during the process
     * @throws IOException if communication with the card fails
     * @see SecureChannelSession
     * @see #getPossibleAuthentikeys()
     */
    public List<byte[]> cardInitiateSecureChannel() throws IOException {

        byte[] pubkey = secureChannel.getPublicKey();

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_INIT_SECURE_CHANNEL, 0x00, 0x00, pubkey);

        logger.fine("SATOCHIPLIB: C-APDU cardInitiateSecureChannel: " + describe(plainApdu));
        APDUResponse respApdu = apduChannel.send(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardInitiateSecureChannel: " + describe(respApdu));

        byte[] keyData = parser.parseInitiateSecureChannel(respApdu);
        possibleAuthentikeys = parser.parseInitiateSecureChannelGetPossibleAuthentikeys(respApdu);
        // setup secure channel
        secureChannel.initiateSecureChannel(keyData);

        return possibleAuthentikeys;
    }

    /**
     * Exports the device's authentication public key.
     *
     * <p>This method retrieves the device's authentication key using the
     * EXPORT_AUTHENTIKEY command. The key is cached for future use and
     * can be accessed via {@link #getAuthentikey()}.</p>
     *
     * <p><strong>Compatibility:</strong></p>
     * <ul>
     *   <li>Satochip v0.12 and higher</li>
     *   <li>All Seedkeeper versions</li>
     *   <li>All Satodime versions</li>
     * </ul>
     *
     * @return the 65-byte uncompressed authentication public key
     * @see #getAuthentikey()
     * @see #getAuthentikeyHex()
     */
    public byte[] cardGetAuthentikey() {

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_EXPORT_AUTHENTIKEY, 0x00, 0x00, new byte[0]);
        logger.fine("SATOCHIPLIB: C-APDU cardExportAuthentikey: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardExportAuthentikey: " + describe(respApdu));

        // parse and recover pubkey
        authentikey = parser.parseBip32GetAuthentikey(respApdu);
        authentikeyHex = parser.toHexString(authentikey);
        logger.fine("SATOCHIPLIB: Authentikey from cardExportAuthentikey:" + authentikeyHex);

        return authentikey;
    }

    /**
     * Retrieves the BIP32 authentication key from the card.
     *
     * <p>This method uses the BIP32_GET_AUTHENTIKEY command to retrieve the
     * authentication key. The returned key is cached for future access.</p>
     *
     * <p>Note: this method is only available for Satochip applet</p>
     *
     * @return the APDU response containing the authentication key data
     * @see #getBip32Authentikey()
     * @see #getBip32AuthentikeyHex()
     */
    public APDUResponse cardBip32GetAuthentikey() {

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_BIP32_GET_AUTHENTIKEY, 0x00, 0x00, new byte[0]);
        logger.fine("SATOCHIPLIB: C-APDU cardBip32GetAuthentikey: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardBip32GetAuthentikey: " + describe(respApdu));

        // parse and recover pubkey
        authentikey = parser.parseBip32GetAuthentikey(respApdu);
        authentikeyHex = parser.toHexString(authentikey);
        logger.fine("SATOCHIPLIB: Authentikey from cardBip32GetAuthentikey:" + authentikeyHex);

        return respApdu;
    }

    /**
     * Exports the PKI public key from the card.
     *
     * <p>This method retrieves the public key used for PKI operations and
     * device authentication. The key is typically used for certificate-based
     * authentication and device identity verification.</p>
     *
     * @return the APDU response containing the PKI public key
     * @see #cardExportPersoCertificate()
     * @see #cardChallengeResponsePerso(byte[])
     */
    public APDUResponse cardExportPkiPubkey() {

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_EXPORT_PKI_PUBKEY, 0x00, 0x00, new byte[0]);
        logger.fine("SATOCHIPLIB: C-APDU cardExportPkiPubkey: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardExportPkiPubkey: " + describe(respApdu));

        // parse and recover pubkey
        authentikey = parser.parseExportPkiPubkey(respApdu);
        authentikeyHex = parser.toHexString(authentikey);
        logger.fine("SATOCHIPLIB: Authentikey from cardExportPkiPubkey:" + authentikeyHex);

        return respApdu;
    }

    /**
     * Retrieves the human-readable label assigned to the card.
     *
     * <p>This method returns the custom label that has been set for the card,
     * which can be used to identify the device in user interfaces. If no label
     * has been set, returns a default value.</p>
     *
     * <p>Labels are useful for:</p>
     * <ul>
     *   <li>Distinguishing between multiple cards</li>
     *   <li>User-friendly device identification</li>
     *   <li>Organizational purposes</li>
     *   <li>Card management systems</li>
     * </ul>
     *
     * <p><strong>Compatibility:</strong></p>
     * <ul>
     *   <li>Satochip v0.12 and higher</li>
     *   <li>All Seedkeeper versions</li>
     *   <li>All Satodime versions</li>
     * </ul>
     *
     * @return the card's label as a UTF-8 string, or "(none)" if not set, or "(unknown)" on error
     * @see #setCardLabel(String)
     */
    public String getCardLabel() {
        logger.fine("SATOCHIPLIB: getCardLabel");

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_CARD_LABEL, 0x00, 0x01, new byte[0]);
        logger.fine("SATOCHIPLIB: C-APDU getCardLabel: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU getCardLabel: " + describe(respApdu));
        int sw = respApdu.getSw();
        String label;
        if (sw == 0x9000){
            byte labelSize = respApdu.getData()[0];
            try {
                label = new String(respApdu.getData(), 1, labelSize, StandardCharsets.UTF_8);
            } catch (Exception e) {
                logger.warning("SATOCHIPLIB: getCardLabel UnicodeDecodeError while decoding card label!");
                label = new String(respApdu.getData(), 1, respApdu.getData().length - 1, StandardCharsets.UTF_8);
            }
        } else if (sw == 0x6D00) {
            logger.fine("SATOCHIPLIB: getCardLabel: label not set");
            label = "(none)";
        } else {
            logger.warning("SATOCHIPLIB: getCardLabel: error while recovering card label, SW: " + String.format("%04X", sw));
            label = "(unknown)";
        }
        return label;
    }

    /**
     * Sets a human-readable label for the card.
     *
     * <p>This method assigns a custom UTF-8 label to the card for identification
     * purposes. The label is stored persistently on the card and can be retrieved
     * using {@link #getCardLabel()}.</p>
     *
     * <p>Label guidelines:</p>
     * <ul>
     *   <li>Use descriptive names for easy identification</li>
     *   <li>Keep length reasonable for display purposes</li>
     *   <li>Use UTF-8 compatible characters</li>
     *   <li>Avoid sensitive information in labels</li>
     * </ul>
     *
     * <p><strong>Compatibility:</strong></p>
     * <ul>
     *   <li>Satochip v0.12 and higher</li>
     *   <li>All Seedkeeper versions</li>
     *   <li>All Satodime versions</li>
     * </ul>
     *
     * @param label the UTF-8 label to assign to the card
     * @return true if the label was set successfully, false otherwise
     * @see #getCardLabel()
     */
    public Boolean setCardLabel(String label) {
        logger.fine("SATOCHIPLIB: setCardLabel");

        byte[] labelData = label.getBytes(StandardCharsets.UTF_8);
        byte[] data = new byte[1 + labelData.length];
        data[0] = (byte) labelData.length;
        System.arraycopy(labelData, 0, data, 1, labelData.length);

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_CARD_LABEL, 0x00, 0x00, data);
        logger.fine("SATOCHIPLIB: C-APDU setCardLabel: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU setCardLabel: " + describe(respApdu));
        int sw = respApdu.getSw();
        if (sw == 0x9000) {
            logger.fine("SATOCHIPLIB: setCardLabel: card label changed");
        }
        return sw == 0x9000;
    }
    
    /****************************************
     *              CARD MGMT               *
     ****************************************/

    /**
     * Performs initial setup of the card with simplified parameters.
     *
     * <p>This is a convenience method that sets up the card with:</p>
     * <ul>
     *   <li>The specified PIN0 and retry count</li>
     *   <li>Randomly generated PIN1, PUK0, and PUK1</li>
     *   <li>Single retry attempts for PUK operations</li>
     * </ul>
     *
     * <p>This method is suitable for basic setup scenarios where only the main PIN
     * needs to be specified.</p>
     *
     * @param pin_tries0 number of retry attempts for PIN0 (typically 3-5)
     * @param pin0 the PIN0 value to set (4-16 bytes recommended)
     * @return the APDU response from the setup command
     * @see #cardSetup(byte, byte, byte[], byte[], byte, byte, byte[], byte[])
     */
    public APDUResponse cardSetup(byte pin_tries0, byte[] pin0) {

        // use random values for pin1, ublk0, ublk1
        SecureRandom random = new SecureRandom();
        byte[] ublk0 = new byte[8];
        byte[] ublk1 = new byte[8];
        byte[] pin1 = new byte[8];
        random.nextBytes(ublk0);
        random.nextBytes(ublk1);
        random.nextBytes(pin1);

        byte ublk_tries0 = (byte) 0x01;
        byte ublk_tries1 = (byte) 0x01;
        byte pin_tries1 = (byte) 0x01;

        return cardSetup(pin_tries0, ublk_tries0, pin0, ublk0, pin_tries1, ublk_tries1, pin1, ublk1);
    }

    /**
     * Performs comprehensive initial setup of the card with full parameter control.
     *
     * <p>This method initializes the card with all security parameters including:</p>
     * <ul>
     *   <li>PIN0 and PIN1 with their respective retry counters</li>
     *   <li>PUK0 and PUK1 (unblock keys) with their retry counters</li>
     *   <li>Memory allocation settings (deprecated)</li>
     *   <li>Access control list settings (deprecated)</li>
     * </ul>
     *
     * <p>After successful setup, the PIN0 is automatically cached for subsequent operations.
     * For Satodime cards, the setup response also updates the internal status.</p>
     *
     * <p><strong>Warning:</strong> This operation can only be performed once per card.
     * Ensure all parameters are correct before calling this method.</p>
     *
     * @param pin_tries0 number of retry attempts for PIN0 before blocking
     * @param ublk_tries0 number of retry attempts for PUK0 before permanent blocking
     * @param pin0 the primary PIN value (4-16 bytes recommended)
     * @param ublk0 the primary unblock key (PUK0) value
     * @param pin_tries1 number of retry attempts for PIN1 before blocking
     * @param ublk_tries1 number of retry attempts for PUK1 before permanent blocking
     * @param pin1 the secondary PIN value
     * @param ublk1 the secondary unblock key (PUK1) value
     * @return the APDU response from the setup command
     * @throws IllegalStateException if the card is already set up
     * @see #cardSetup(byte, byte[])
     */
    public APDUResponse cardSetup(
            byte pin_tries0, byte ublk_tries0, byte[] pin0, byte[] ublk0,
            byte pin_tries1, byte ublk_tries1, byte[] pin1, byte[] ublk1) {

        byte[] pin = {0x4D, 0x75, 0x73, 0x63, 0x6C, 0x65, 0x30, 0x30}; //default pin
        byte cla = (byte) 0xB0;
        byte ins = INS_SETUP;
        byte p1 = 0;
        byte p2 = 0;

        // data=[pin_length(1) | pin |
        //        pin_tries0(1) | ublk_tries0(1) | pin0_length(1) | pin0 | ublk0_length(1) | ublk0 |
        //        pin_tries1(1) | ublk_tries1(1) | pin1_length(1) | pin1 | ublk1_length(1) | ublk1 |
        //        memsize(2) | memsize2(2) | ACL(3) |
        //        option_flags(2) | hmacsha160_key(20) | amount_limit(8)]
        int optionsize = 0;
        int option_flags = 0; // do not use option (mostly deprecated)
        int offset = 0;
        int datasize = 16 + pin.length + pin0.length + pin1.length + ublk0.length + ublk1.length + optionsize;
        byte[] data = new byte[datasize];

        data[offset++] = (byte) pin.length;
        System.arraycopy(pin, 0, data, offset, pin.length);
        offset += pin.length;
        // pin0 & ublk0
        data[offset++] = pin_tries0;
        data[offset++] = ublk_tries0;
        data[offset++] = (byte) pin0.length;
        System.arraycopy(pin0, 0, data, offset, pin0.length);
        offset += pin0.length;
        data[offset++] = (byte) ublk0.length;
        System.arraycopy(ublk0, 0, data, offset, ublk0.length);
        offset += ublk0.length;
        // pin1 & ublk1
        data[offset++] = pin_tries1;
        data[offset++] = ublk_tries1;
        data[offset++] = (byte) pin1.length;
        System.arraycopy(pin1, 0, data, offset, pin1.length);
        offset += pin1.length;
        data[offset++] = (byte) ublk1.length;
        System.arraycopy(ublk1, 0, data, offset, ublk1.length);
        offset += ublk1.length;

        // memsize default (deprecated)
        data[offset++] = (byte) 00;
        data[offset++] = (byte) 32;
        data[offset++] = (byte) 00;
        data[offset++] = (byte) 32;

        // ACL (deprecated)
        data[offset++] = (byte) 0x01;
        data[offset++] = (byte) 0x01;
        data[offset++] = (byte) 0x01;

        APDUCommand plainApdu = new APDUCommand(cla, ins, p1, p2, data);
        logger.fine("SATOCHIPLIB: C-APDU cardSetup: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardSetup: " + describe(respApdu));

        if (respApdu.isOK()) {
            setPin0(pin0);

            if (this.cardType.equals("satodime")) { // cache values
                this.satodimeStatus.updateStatusFromSetup(respApdu);
            }
        }

        return respApdu;
    }

    /**
     * Sends a factory reset command to the card.
     * Factory reset is triggered by sending a fixed number of successive reset command to the card.
     * The user must remove the card from the reader between each reset command.
     *
     * <p>Factory reset resets the card to its factory state, erasing all data including:</p>
     * <ul>
     *   <li>All stored keys and seeds</li>
     *   <li>PIN and PUK settings</li>
     *   <li>All user data and configurations</li>
     * </ul>
     *
     * <p><strong>Warning:</strong> Factory reset is irreversible and will permanently
     * destroy all user data on the card. Use with extreme caution.</p>
     *
     * <p>Note: This command must be sent without secure channel encryption and
     * should not be mixed with other commands to ensure proper execution.</p>
     *
     * <p><strong>Compatibility: </strong></p>
     * <ul>
     *   <li>Satochip v0.12-0.4 and higher</li>
     *   <li>Seedkeeper v0.1 </li>
     *   <li>Not supported on satodime</li>
     * </ul>
     *
     * @return the APDU response from the reset command
     * @throws Exception if the reset operation fails
     */
    public APDUResponse cardSendResetCommand() throws Exception {
        byte[] data = new byte[]{};

        APDUCommand plainApdu = new APDUCommand(
                0xB0,
                INS_RESET_TO_FACTORY,
                0x00,
                0x00,
                data
        );

        // reset command must be sent in clear, without other commands interferring between reset commands
        logger.fine("SATOCHIPLIB: C-APDU cardSendResetCommand: " + describe(plainApdu));
        APDUResponse respApdu = apduChannel.send(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardSendResetCommand: " + describe(respApdu));

        return respApdu;
    }

    /**
     * Protocol version from which the Satochip applet supports factory reset v3, encoded as
     * {@link ApplicationStatus#getProtocolVersion()} reports it: 0x0010 is protocol 0.16.
     */
    private static final int PROTOCOL_VERSION_FACTORY_RESET_V3 = 0x0010; // v0.16

    /**
     * Resets the card to its factory state (factory reset v3).
     *
     * <p>Factory reset v3 is a single command (ins 0xFD, p1 0xAA, p2 0x55) sent through the
     * secure channel. It requires neither the PIN nor a blocked PUK, so it also works on a card
     * whose PIN is forgotten.</p>
     *
     * <p>Factory reset erases the seed, the imported keys, the 2FA, the PIN and the PUK, and
     * resets the card label and policies. The authentikey and the personalization certificate
     * are kept, so the card can still prove its authenticity afterwards.</p>
     *
     * <p><strong>Warning:</strong> Factory reset is irreversible and will permanently
     * destroy all user data on the card. Use with extreme caution.</p>
     *
     * <p><strong>Compatibility: </strong> Satochip v0.16-0.0 and higher only. For older Satochip
     * and for SeedKeeper, see {@link #cardSendResetCommand()}.</p>
     *
     * @return the APDU response from the reset command
     * @throws UnsupportedOperationException if the card is not a Satochip v0.16 or higher
     * @throws APDUException if the card setup is not done, or the card refuses the reset
     * @throws Exception if the communication with the card fails
     */
    public APDUResponse cardResetFactoryV3() throws Exception {
        logger.fine("SATOCHIPLIB: cardResetFactoryV3");

        cardGetStatus();
        if (!status.isSetupDone()) {
            // nothing to reset, and the applet refuses the command before setup
            throw new APDUException(0x9C04, "Card setup not done");
        }
        if (!"satochip".equals(cardType)) {
            throw new UnsupportedOperationException("Factory reset v3 is not supported by " + cardType);
        }
        if (status.getProtocolVersion() < PROTOCOL_VERSION_FACTORY_RESET_V3) {
            throw new UnsupportedOperationException(
                    "Factory reset v3 requires a Satochip applet v0.16-0.0 or higher, found v"
                            + status.getCardVersionString());
        }

        APDUCommand plainApdu = new APDUCommand(
                0xB0,
                INS_RESET_TO_FACTORY_V3,
                FACTORY_RESET_V3_P1_MAGIC,
                FACTORY_RESET_V3_P2_MAGIC,
                new byte[0]
        );
        logger.fine("SATOCHIPLIB: C-APDU cardResetFactoryV3: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardResetFactoryV3: " + describe(respApdu));

        int sw = respApdu.getSw();
        if (sw == 0x9000) {
            logger.info("SATOCHIPLIB: card has been reset to factory");
            // the card closed its secure channel and is back to its fresh-install state,
            // without PIN: the cached PIN and status are stale
            secureChannel.resetSecureChannel();
            status = null;
            pin0 = null;
        } else if (sw == 0x9C04) {
            throw new APDUException(sw, "Card setup not done");
        } else if (sw == 0x6D00) {
            throw new UnsupportedOperationException("Factory reset v3 is not supported by this card");
        } else {
            throw new APDUException(sw, "Factory reset failed");
        }
        return respApdu;
    }

    /****************************************
     *             PIN MGMT                  *
     ****************************************/

    /**
     * Stores a PIN0 value for subsequent automatic authentication.
     *
     * <p>This method caches the PIN0 value which will be used automatically
     * when PIN verification is required. The PIN is stored in memory until
     * the session is disconnected or explicitly cleared.</p>
     *
     * @param pin the PIN0 value to cache (typically 4-16 bytes)
     * @see #cardVerifyPIN()
     * @see #cardDisconnect()
     */
    public void setPin0(byte[] pin) {
        this.pin0 = new byte[pin.length];
        System.arraycopy(pin, 0, this.pin0, 0, pin.length);
    }

    /**
     * Verifies a PIN against the card with explicit PIN parameter.
     *
     * <p>This method verifies the provided PIN with the card. If the PIN is null,
     * it will use the cached PIN0 value. Successful verification allows access to
     * protected operations.</p>
     *
     * <p>The method handles various authentication error conditions:</p>
     * <ul>
     *   <li>Wrong PIN with remaining attempts</li>
     *   <li>Wrong PIN (legacy format)</li>
     *   <li>Blocked PIN requiring PUK</li>
     *   <li>Factory reset condition</li>
     * </ul>
     *
     * <p>Upon successful verification, the PIN is cached for future operations.</p>
     *
     * @param pin the PIN to verify, or null to use cached PIN0
     * @return the APDU response from the verification command
     * @throws WrongPINException if the PIN is incorrect, includes retry count
     * @throws WrongPINLegacyException if the PIN is incorrect (legacy format)
     * @throws BlockedPINException if the PIN is blocked and requires PUK
     * @throws ResetToFactoryException if the card has been reset to factory state
     * @throws RuntimeException if no PIN is available and none was provided
     * @see #setPin0(byte[])
     * @see #cardVerifyPIN()
     */
    public APDUResponse cardVerifyPIN(byte[] pin) throws Exception {

        byte[] mypin = pin;
        if (mypin == null){
            if (pin0 == null) {
                // TODO: specific exception
                throw new RuntimeException("PIN required!");
            }
            mypin = pin0;
        }

        try {
            APDUCommand plainApdu = new APDUCommand(0xB0, INS_VERIFY_PIN, 0x00, 0x00, mypin);
            logger.fine("SATOCHIPLIB: C-APDU cardVerifyPIN: " + describe(plainApdu));
            APDUResponse rapdu = this.cardTransmit(plainApdu);
            logger.fine("SATOCHIPLIB: R-APDU cardVerifyPIN: " + describe(rapdu));

            rapdu.checkAuthOK();
            this.pin0 = mypin; // cache new pin
            return rapdu;

        } catch (WrongPINException e) {
            this.pin0 = null;
            throw e;
        } catch (WrongPINLegacyException e) {
            this.pin0 = null;
            throw e;
        } catch (BlockedPINException e) {
            this.pin0 = null;
            throw e;
        } catch (APDUException e){
            this.pin0 = null;
            throw e;
        } catch (Exception e){
            this.pin0 = null;
            throw e;
        }
    }

    /**
     * Verifies the cached PIN0 against the card.
     *
     * <p>This is a convenience method that uses the previously cached PIN0 value
     * for verification. The PIN must have been set using {@link #setPin0(byte[])}
     * or a previous successful verification.</p>
     *
     * @return the APDU response from the verification command
     * @throws Exception if verification fails or no PIN is cached
     * @see #cardVerifyPIN(byte[])
     * @see #setPin0(byte[])
     */
    public APDUResponse cardVerifyPIN() throws Exception {
        return cardVerifyPIN(this.pin0);
    }

    /**
     * Changes the PIN0 from an old value to a new value.
     *
     * <p>This method allows changing the PIN0 by providing both the current PIN
     * and the desired new PIN. The operation requires that the current PIN is
     * correct and that the card is not in a blocked state.</p>
     *
     * <p>Upon successful completion, the new PIN is automatically cached for
     * future operations.</p>
     *
     * @param oldPin the current PIN0 value
     * @param newPin the new PIN0 value to set
     * @return the APDU response from the change command
     * @throws WrongPINException if the old PIN is incorrect
     * @throws WrongPINLegacyException if the old PIN is incorrect (legacy format)
     * @throws BlockedPINException if the PIN is blocked
     * @throws Exception if the operation fails
     * @see #setPin0(byte[])
     */
    public APDUResponse cardChangePin(byte[] oldPin, byte[] newPin) throws Exception {
        logger.fine("SATOCHIPLIB: changeCardPin");

        byte[] data = new byte[1 + oldPin.length + 1 + newPin.length];
        data[0] = (byte) oldPin.length;
        System.arraycopy(oldPin, 0, data, 1, oldPin.length);
        data[1 + oldPin.length] = (byte) newPin.length;
        System.arraycopy(newPin, 0, data, 2 + oldPin.length, newPin.length);
        setPin0(newPin);
        try{
            APDUCommand plainApdu = new APDUCommand(0xB0, INS_CHANGE_PIN, 0x00, 0x00, data);
            logger.fine("SATOCHIPLIB: C-APDU changeCardPin: " + describe(plainApdu));
            APDUResponse rapdu = this.cardTransmit(plainApdu);
            logger.fine("SATOCHIPLIB: R-APDU changeCardPin: " + describe(rapdu));

            rapdu.checkAuthOK();
            return rapdu;

        } catch (WrongPINException e) {
            this.pin0 = null;
            throw e;
        } catch (WrongPINLegacyException e) {
            this.pin0 = null;
            throw e;
        } catch (BlockedPINException e) {
            this.pin0 = null;
            throw e;
        } catch (APDUException e){
            this.pin0 = null;
            throw e;
        } catch (Exception e){
            this.pin0 = null;
            throw e;
        }
    }

    /**
     * Protocol version from which the Satochip applet expects a length-prefixed UNBLOCK PIN
     * payload. Encoded the way {@link ApplicationStatus#getProtocolVersion()} reports it:
     * {@code (major &lt;&lt; 8) | minor}, so 0x0010 is protocol 0.16.
     */
    private static final int PROTOCOL_VERSION_SIZE_PREFIXED_UNBLOCK = 0x0010; // v0.16

    /**
     * Unblocks a blocked PIN using the corresponding PUK (PIN Unblock Key).
     *
     * <p>When a PIN becomes blocked due to too many incorrect attempts, this method
     * can be used to unblock it using the PUK. The PUK itself has limited retry
     * attempts, and if exhausted, may trigger a factory reset.</p>
     *
     * <p>Successful unblocking resets the PIN retry counter, allowing normal PIN
     * operations to resume. The PIN keeps its previous value; to replace a forgotten
     * PIN at the same time, use {@link #cardUnblockPin(byte[], byte[])}, which requires
     * a Satochip running applet v0.16 or later.</p>
     *
     * @param puk the PIN Unblock Key (PUK) to use for unblocking
     * @return the APDU response from the unblock command
     * @throws WrongPINException if the PUK is incorrect
     * @throws WrongPINLegacyException if the PUK is incorrect (legacy format)
     * @throws BlockedPINException if the PUK itself is blocked
     * @throws ResetToFactoryException if the card triggers a factory reset
     * @throws Exception if the operation fails
     */
    public APDUResponse cardUnblockPin(byte[] puk) throws Exception {
        return cardUnblockPin(puk, null);
    }

    /**
     * Unblocks a blocked PIN using the PUK and, optionally, replaces the PIN.
     *
     * <p>The wire format depends on the applet: Satochip v0.16 introduced a
     * length-prefixed payload {@code [PUK_size(1b) | PUK | (optional) PIN_size(1b) | PIN]},
     * while earlier Satochip versions, SeedKeeper and Satodime expect the bare PUK with no
     * prefix. The two are mutually incompatible, so the right one is selected from the applet
     * type and the protocol version reported by GET STATUS (which is cached, see
     * {@link #getApplicationStatus()}).</p>
     *
     * @param puk the PIN Unblock Key (PUK) to use for unblocking
     * @param newPin the PIN to set once unblocked, or {@code null} to keep the previous PIN.
     *               Only supported on Satochip applet v0.16 and later.
     * @return the APDU response from the unblock command
     * @throws IllegalArgumentException if the PUK is missing, or if a new PIN is requested on an
     *                                  applet that does not support it
     * @throws WrongPINException if the PUK is incorrect
     * @throws WrongPINLegacyException if the PUK is incorrect (legacy format)
     * @throws BlockedPINException if the PUK itself is blocked
     * @throws ResetToFactoryException if the card triggers a factory reset
     * @throws Exception if the operation fails
     */
    public APDUResponse cardUnblockPin(byte[] puk, byte[] newPin) throws Exception {
        if (puk == null || puk.length == 0) {
            throw new IllegalArgumentException("The PUK is required to unblock the PIN");
        }
        if (puk.length > 255) {
            throw new IllegalArgumentException("PUK too long: " + puk.length);
        }

        boolean sizePrefixed = usesSizePrefixedUnblockFormat();
        if (newPin != null && !sizePrefixed) {
            throw new IllegalArgumentException(
                    "Setting a new PIN while unblocking requires a Satochip running applet v0.16 "
                            + "or later; this card only supports unblocking with the PUK alone");
        }

        byte[] data;
        if (sizePrefixed) {
            // v0.16: [PUK_size(1b) | PUK | (optional) PIN_size(1b) | PIN]
            if (newPin != null && (newPin.length == 0 || newPin.length > 255)) {
                throw new IllegalArgumentException("Invalid new PIN length: " + newPin.length);
            }
            int size = 1 + puk.length + (newPin == null ? 0 : 1 + newPin.length);
            data = new byte[size];
            int offset = 0;
            data[offset++] = (byte) puk.length;
            System.arraycopy(puk, 0, data, offset, puk.length);
            offset += puk.length;
            if (newPin != null) {
                data[offset++] = (byte) newPin.length;
                System.arraycopy(newPin, 0, data, offset, newPin.length);
            }
        } else {
            // Legacy: the bare PUK, no length prefix.
            data = puk;
        }

        APDUCommand plainApdu = new APDUCommand(
                0xB0,
                INS_UNBLOCK_PIN,
                0x00,
                0x00,
                data
        );

        try{
            logger.fine("SATOCHIPLIB: C-APDU cardUnblockPin (format: "
                    + (sizePrefixed ? "v0.16 size-prefixed" : "legacy") + ")");
            APDUResponse rapdu = this.cardTransmit(plainApdu);
            logger.fine("SATOCHIPLIB: R-APDU cardUnblockPin: " + describe(rapdu));

            rapdu.checkAuthOK();
            return rapdu;

        } catch (WrongPINException e) {
            this.pin0 = null;
            throw e;
        } catch (WrongPINLegacyException e) {
            this.pin0 = null;
            throw e;
        } catch (BlockedPINException e) {
            this.pin0 = null;
            throw e;
        } catch (ResetToFactoryException e) {
            this.pin0 = null;
            throw e;
        } catch (APDUException e){
            this.pin0 = null;
            throw e;
        } catch (Exception e){
            this.pin0 = null;
            throw e;
        }

    }

    /**
     * Whether this card expects the v0.16 length-prefixed UNBLOCK PIN payload.
     *
     * <p>Only the Satochip applet changed format. SeedKeeper and Satodime keep the legacy
     * bare-PUK payload regardless of their own version numbering, so they are excluded by applet
     * type rather than by version.</p>
     *
     * @return true for a Satochip running applet v0.16 or later
     */
    private boolean usesSizePrefixedUnblockFormat() throws IOException {
        if (!"satochip".equals(cardType)) {
            return false;
        }
        if (status == null) {
            cardGetStatus(); // populates the cached status
        }
        return status != null
                && status.getProtocolVersion() >= PROTOCOL_VERSION_SIZE_PREFIXED_UNBLOCK;
    }

    /****************************************
     *                BIP32                 *
     ****************************************/

    /**
     * Imports a master seed into the card for BIP32 operations.
     *
     * <p>This method stores a master seed on the card which will be used as the root
     * for all BIP32 hierarchical deterministic key derivations. The seed should be
     * generated using a cryptographically secure random number generator.</p>
     *
     * <p>Common seed lengths:</p>
     * <ul>
     *   <li>16 bytes (128 bits) - minimum recommended</li>
     *   <li>24 bytes (192 bits) - good security</li>
     *   <li>32 bytes (256 bits) - maximum security</li>
     * </ul>
     *
     * <p><strong>Warning:</strong> Ensure the seed is properly backed up before importing.</p>
     *
     * @param masterseed the master seed bytes to import (16-64 bytes)
     * @return the APDU response from the import command
     * @throws IllegalArgumentException if masterseed is null or outside 16-64 bytes
     * @throws APDUException if the card rejects the import
     * @see #cardResetSeed(byte[], byte[])
     * @see #cardBip32GetExtendedKey(String, Byte, Integer)
     */
    public APDUResponse cardBip32ImportSeed(byte[] masterseed) throws APDUException {
        if (masterseed == null || masterseed.length < 16 || masterseed.length > 64) {
            throw new IllegalArgumentException("Wrong seed length (should be 16-64)");
        }
        APDUCommand plainApdu = new APDUCommand(0xB0, INS_BIP32_IMPORT_SEED, masterseed.length, 0x00, masterseed);

        logger.fine("SATOCHIPLIB: C-APDU cardBip32ImportSeed: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardBip32ImportSeed: " + describe(respApdu));

        return respApdu.checkOK();
    }

    /**
     * Resets the BIP32 seed with PIN and optional 2FA challenge-response.
     *
     * <p>This method clears the existing BIP32 seed from the card, allowing a new
     * seed to be imported. The operation requires PIN verification and optionally
     * supports 2FA challenge-response authentication for additional security.</p>
     *
     * <p>After successful reset, a new seed can be imported using
     * {@link #cardBip32ImportSeed(byte[])}.</p>
     *
     * @param pin the PIN0 for authentication
     * @param chalresponse optional 2FA challenge response (20 bytes), or null if not using 2FA
     * @return the APDU response from the reset command
     * @throws IllegalArgumentException if chalresponse is not null and not exactly 20 bytes
     * @see #cardBip32ImportSeed(byte[])
     */
    public APDUResponse cardResetSeed(byte[] pin, byte[] chalresponse) {

        byte p1 = (byte) pin.length;
        byte[] data;
        if (chalresponse == null) {
            data = new byte[pin.length];
            System.arraycopy(pin, 0, data, 0, pin.length);
        } else if (chalresponse.length == 20) {
            data = new byte[pin.length + 20];
            int offset = 0;
            System.arraycopy(pin, 0, data, offset, pin.length);
            offset += pin.length;
            System.arraycopy(chalresponse, 0, data, offset, chalresponse.length);
        } else {
            throw new RuntimeException("Wrong challenge-response length (should be 20)");
        }

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_BIP32_RESET_SEED, p1, 0x00, data);
        logger.fine("SATOCHIPLIB: C-APDU cardResetSeed: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardResetSeed: " + describe(respApdu));
        // TODO: check SW code for particular status

        return respApdu;
    }

    /**
     * Derives an extended key using the default BIP32 path.
     *
     * <p>This convenience method uses the default BIP32 path set via
     * {@link #setDefaultBip32path(String)} or falls back to "m/44'/60'/0'/0/0"
     * if no default is set.</p>
     *
     * @return array containing [public_key, chain_code] where public_key is 65 bytes
     *         and chain_code is 32 bytes
     * @throws Exception if the derivation fails or no seed is available
     * @see #cardBip32GetExtendedKey(String, Byte, Integer)
     * @see #setDefaultBip32path(String)
     */
    public byte[][] cardBip32GetExtendedKey() throws Exception {
        if (defaultBip32path == null) {
            defaultBip32path = "m/44'/60'/0'/0/0";
        }
        return cardBip32GetExtendedKey(defaultBip32path, null, null);
    }

    /**
     * Derives an extended key for the specified BIP32 path with optional parameters.
     *
     * <p>This method performs BIP32 hierarchical deterministic key derivation on the card.
     * The path specifies which key to derive from the master seed. The method supports
     * various derivation options and can handle both public and private key derivation.</p>
     *
     * <p>Path format examples:</p>
     * <ul>
     *   <li>"m/44'/0'/0'/0/0" - Bitcoin mainnet first account, first address</li>
     *   <li>"m/44'/60'/0'/0/0" - Ethereum mainnet first account, first address</li>
     *   <li>"m/49'/0'/0'/0/0" - Bitcoin P2SH-P2WPKH</li>
     * </ul>
     *
     * <p>The apostrophe (') indicates hardened derivation (adds 0x80000000 to the index).</p>
     *
     * @param stringPath the BIP32 derivation path as a string (maximum 10 levels deep)
     * @param flags optional derivation flags:
     *              <ul>
     *                <li>0x40 - derive public key (default)</li>
     *                <li>0x42 - derive private key</li>
     *                <li>0x44 - BIP85 derivation</li>
     *              </ul>
     * @param sid optional SeedKeeper secret ID for secure derivation
     * @return array containing [key, chain_code] where key is 33 bytes (compressed public)
     *         or 65 bytes (uncompressed public) or 32 bytes (private), and chain_code is 32 bytes
     * @throws Exception if the path is invalid, too deep, or derivation fails
     * @see #cardBip32GetExtendedKey()
     * @see #cardBip32GetXpub(String, long, Integer)
     */
    public byte[][] cardBip32GetExtendedKey(String stringPath, Byte flags, Integer sid) throws Exception {
        logger.fine("SATOCHIPLIB: cardBip32GetExtendedKey");
        Bip32Path parsedPath = new Bip32Path(stringPath);
        if (parsedPath.getDepth() > 10) {
            throw new Exception("Path length exceeds maximum depth of 10: " + parsedPath.getDepth());
        }

        byte p1 = parsedPath.getDepth().byteValue();
        byte optionFlags = (byte) 0x40;
        if (flags != null) {
            optionFlags = flags;
        }
        byte p2 = optionFlags;

        byte[] data = parsedPath.getBytes();

        if (sid != null) {
            data = Arrays.copyOf(data, data.length + 2);
            data[data.length - 2] = (byte) ((sid >> 8) & 0xFF);
            data[data.length - 1] = (byte) (sid & 0xFF);
        }

        while (true) {
            APDUCommand plainApdu = new APDUCommand(
                    0xB0,
                    INS_BIP32_GET_EXTENDED_KEY,
                    p1,
                    p2,
                    data
            );
            logger.fine("SATOCHIPLIB: C-APDU cardBip32GetExtendedKey: " + describe(plainApdu));
            APDUResponse respApdu = this.cardTransmit(plainApdu);
            logger.fine("SATOCHIPLIB: R-APDU cardBip32GetExtendedKey: " + describe(respApdu));
            if (respApdu.getSw() == 0x9C01) {
                logger.fine("SATOCHIPLIB: cardBip32GetExtendedKey: Reset memory...");
                // reset memory flag
                p2 = (byte) (p2 ^ 0x80);
                plainApdu = new APDUCommand(
                        0xB0,
                        INS_BIP32_GET_EXTENDED_KEY,
                        p1,
                        p2,
                        data
                );
                respApdu = this.cardTransmit(plainApdu);
                // reset the flag then restart
                p2 = optionFlags;
                continue;
            }
            // other (unexpected) error
            if (respApdu.getSw() != 0x9000) {
                throw new Exception("SATOCHIPLIB: cardBip32GetExtendedKey:" +
                        "Unexpected error during BIP32 derivation. SW: " +
                        String.format("%04X", respApdu.getSw())
                );
            }
            // success
            if (respApdu.getSw() == 0x9000) {
                byte[] response = respApdu.getData();
                if ((optionFlags & 0x04) == 0x04) { // BIP85
                    //todo: enable?
                    logger.fine("SATOCHIPLIB: cardBip32GetExtendedKey: BIP85 derivation");
                    extendedKey = parser.parseBip85GetExtendedKey(respApdu)[0];
                    extendedKeyHex = parser.toHexString(extendedKey);
                } else if ((optionFlags & 0x02) == 0x00) { // BIP32 pubkey
                    logger.fine("SATOCHIPLIB: cardBip32GetExtendedKey: BIP32 derivation");
                    if ((response[32] & 0x80) == 0x80) {
                        logger.warning("SATOCHIPLIB: cardBip32GetExtendedKey: unsupported legacy child derivation optimization");
                        throw new Exception("Unsupported legacy option during BIP32 derivation");
                    }
                    byte[][] extendedKeyData = parser.parseBip32GetExtendedKey(respApdu);
                    extendedKey = extendedKeyData[0];// todo: return array
                    extendedChaincode = extendedKeyData[1];
                    extendedKeyHex = parser.toHexString(extendedKey);
                    return extendedKeyData;
                } else { // BIP32 privkey
                    byte[][] extendedPrivKeyData = parser.parseBip32GetExtendedKey(respApdu);
                    extendedPrivKey = extendedPrivKeyData[0];
                    extendedPrivKeyHex = parser.toHexString(extendedPrivKey);
                    return extendedPrivKeyData;
                }
            }
        }
    }

    /**
     * Returns the cached extended key from the last derivation operation.
     *
     * <p>This method is primarily used for testing purposes and returns the
     * extended key that was cached from the most recent call to
     * {@link #cardBip32GetExtendedKey(String, Byte, Integer)}.</p>
     *
     * @return the cached extended key bytes, or null if no derivation has been performed
     * @see #cardBip32GetExtendedKey(String, Byte, Integer)
     */
    public byte[] getExtendedKey() {
        return extendedKey;
    }

    /**
     * Derives and formats a BIP32 extended public key (xpub) for the specified path.
     *
     * <p>This method performs BIP32 key derivation and formats the result as a
     * Base58Check-encoded extended public key string. The xpub format includes:</p>
     * <ul>
     *   <li>Version bytes (4 bytes) - determines network and key type</li>
     *   <li>Depth (1 byte) - how many derivations from master</li>
     *   <li>Parent fingerprint (4 bytes) - first 4 bytes of parent key hash</li>
     *   <li>Child number (4 bytes) - derivation index of this key</li>
     *   <li>Chain code (32 bytes) - for further derivations</li>
     *   <li>Public key (33 bytes) - compressed public key</li>
     * </ul>
     *
     * <p>Common xtype values:</p>
     * <ul>
     *   <li>0x0488B21E - Bitcoin mainnet P2PKH (xpub)</li>
     *   <li>0x043587CF - Bitcoin testnet P2PKH (tpub)</li>
     *   <li>0x049D7CB2 - Bitcoin mainnet P2SH-P2WPKH (ypub)</li>
     *   <li>0x04B24746 - Bitcoin mainnet P2WPKH (zpub)</li>
     * </ul>
     *
     * @param path the BIP32 derivation path (e.g., "m/44'/0'/0'")
     * @param xtype the extended key version type for network/format identification
     * @param sid optional SeedKeeper secret ID for secure derivation
     * @return the Base58Check-encoded extended public key string
     * @throws Exception if derivation fails or path is invalid
     * @see #cardBip32GetExtendedKey(String, Byte, Integer)
     */
    public String cardBip32GetXpub(String path, long xtype, Integer sid) throws Exception {
        logger.fine("SATOCHIPLIB: cardBip32GetXpub");

        byte[] childPubkey, childChaincode;
        byte optionFlags = (byte) 0x40;

        // Get extended key
        cardBip32GetExtendedKey(path, optionFlags, sid);

        childPubkey = extendedKey;
        childChaincode = extendedChaincode;

        // Pubkey should be in compressed form
        if (extendedKey.length != 33) {
            childPubkey = parser.compressPubKey(extendedKey);
        }

        Bip32Path parsedPath = new Bip32Path(path);
        int depth = parsedPath.getDepth();
        byte[] bytePath = parsedPath.getBytes();
        byte[] fingerprintBytes = new byte[4];
        byte[] childNumberBytes = new byte[4];

        if (depth > 0) {
            // Get parent info
            String parentPath = Bip32Path.getBip32PathParentPath(path);

            cardBip32GetExtendedKey(parentPath, optionFlags, sid);
            byte[] parentPubkeyBytes = extendedKey;

            // Pubkey should be in compressed form
            if (parentPubkeyBytes.length != 33) {
                parentPubkeyBytes = parser.compressPubKey(parentPubkeyBytes);
            }

            fingerprintBytes = Arrays.copyOfRange(digestRipeMd160(Sha256.hash(parentPubkeyBytes)), 0, 4);
            childNumberBytes = Arrays.copyOfRange(bytePath, bytePath.length - 4, bytePath.length);
        }

        byte[] xtypeBytes = ByteBuffer.allocate(4).putInt((int) xtype).array();
        byte[] xpubBytes = new byte[78];
        System.arraycopy(xtypeBytes, 0, xpubBytes, 0, 4);
        xpubBytes[4] = (byte) depth;
        System.arraycopy(fingerprintBytes, 0, xpubBytes, 5, 4);
        System.arraycopy(childNumberBytes, 0, xpubBytes, 9, 4);
        System.arraycopy(childChaincode, 0, xpubBytes, 13, 32);
        System.arraycopy(childPubkey, 0, xpubBytes, 45, 33);

        if (xpubBytes.length != 78) {
            throw new Exception("wrongXpubLength " + xpubBytes.length + " " + 78);
        }

        String xpub = Base58.encodeChecked(xpubBytes);
        logger.fine("SATOCHIPLIB: cardBip32GetXpub: xpub computed at depth " + depth);
        return xpub;
    }

    /**
     * Computes the RIPEMD-160 hash of the input data.
     *
     * <p>RIPEMD-160 is used in Bitcoin for creating addresses from public keys.
     * It produces a 20-byte hash value.</p>
     *
     * @param input the input bytes to hash
     * @return the 20-byte RIPEMD-160 hash
     */
    public static byte[] digestRipeMd160(byte[] input) {
        RIPEMD160Digest digest = new RIPEMD160Digest();
        digest.update(input, 0, input.length);
        byte[] ripmemdHash = new byte[20];
        digest.doFinal(ripmemdHash, 0);
        return ripmemdHash;
    }

    /****************************************
     *             SIGNATURES              *
     ****************************************/

    /**
     * Signs a transaction hash using the specified key with optional 2FA.
     *
     * <p>This method creates a digital signature for a transaction hash using either
     * a specific key slot or the BIP32-derived key. The signature can be used to
     * authorize cryptocurrency transactions.</p>
     *
     * <p>Key number values:</p>
     * <ul>
     *   <li>0x00-0xFE - Specific key slot number</li>
     *   <li>0xFF - Use current BIP32-derived key</li>
     * </ul>
     *
     * <p>The method supports optional 2FA challenge-response for additional security.
     * When 2FA is used, the challenge response must be exactly 20 bytes.</p>
     *
     * @param keynbr the key number to use for signing (0xFF for BIP32 key)
     * @param txhash the 32-byte transaction hash to sign
     * @param chalresponse optional 20-byte 2FA challenge response, or null
     * @return the APDU response containing the DER-encoded signature
     * @throws IllegalArgumentException if txhash is not 32 bytes or chalresponse is not 20 bytes
     * @throws APDUException if the card rejects signing
     * @see #cardBip32GetExtendedKey(String, Byte, Integer)
     */
    public APDUResponse cardSignTransactionHash(byte keynbr, byte[] txhash, byte[] chalresponse) throws APDUException {

        byte[] data;
        if (txhash == null || txhash.length != 32) {
            throw new IllegalArgumentException("Wrong txhash length (should be 32)");
        }
        if (chalresponse == null) {
            data = new byte[32];
            System.arraycopy(txhash, 0, data, 0, txhash.length);
        } else if (chalresponse.length == 20) {
            data = new byte[32 + 2 + 20];
            int offset = 0;
            System.arraycopy(txhash, 0, data, offset, txhash.length);
            offset += 32;
            data[offset++] = (byte) 0x80; // 2 middle bytes for 2FA flag
            data[offset++] = (byte) 0x00;
            System.arraycopy(chalresponse, 0, data, offset, chalresponse.length);
        } else {
            throw new IllegalArgumentException("Wrong challenge-response length (should be 20)");
        }
        APDUCommand plainApdu = new APDUCommand(0xB0, INS_SIGN_TRANSACTION_HASH, keynbr, 0x00, data);

        logger.fine("SATOCHIPLIB: C-APDU cardSignTransactionHash: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardSignTransactionHash: " + describe(respApdu));

        return respApdu.checkOK();
    }


    /**
     * This function generates a tweaked private keys, as used in Bitcoin taproot (TapTweak).
     * See https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
     * See also https://bitcoinops.org/img/posts/taproot-workshop/taproot-workshop.pdf
     *
     * A private key must first be available, either from a keyslot or
     * derived from a BIP32 seed using cardBip32GetExtendedKey().
     * The chip then stores the tweaked key in a dedicated keyslot and available next for schnorr signing.
     * The function returns the public key corresponding to the private key.
     *
     * @param keynbr key number or 0xFF for the last derived Bip32 extended key
     * @param tweak 32-byte Merkle root, or null/empty for BIP86 (no script tree).
     *              A 32-byte all-zero root produces a different output key.
     * @param bypass_flag if set to True, the tweak is bypassed and the private key is used as is (for example for Nostr signatures)
     * @return the tweaked public key as 65 bytes (uncompressed public)
     * @throws IllegalArgumentException
     * @throws UnsupportedOperationException if tweaking is requested on a protocol older than 0.16
     * @throws APDUException if command APDU fails
     * @see #cardBip32GetExtendedKey(String, Byte, Integer)
     *
     */
    public byte[] cardTaprootTweakPrivateKey(int keynbr, byte[] tweak, Boolean bypass_flag) throws Exception {

        int tweakSize = (tweak == null) ? 0 : tweak.length;
        if (tweakSize != 0 && tweakSize != 32) {
            throw new IllegalArgumentException("Wrong tweak length (should be 0 or 32)");
        }
        if (!bypass_flag) {
            if (status == null) {
                cardGetStatus().checkOK();
            }
            if (status.getProtocolVersion() == 0) {
                throw new IllegalStateException("Card protocol version unavailable");
            }
            if (status.getProtocolVersion() < 0x0010) {
                throw new UnsupportedOperationException("Taproot tweaking requires Satochip applet protocol 0.16 or later");
            }
        }

        //data: [tweak_size (1b) | tweak data (0 or 32b)]
        byte[] data = new byte[1 + tweakSize];
        int offset = 0;
        data[offset++] = (byte) tweakSize;
        if (tweakSize > 0) {
            System.arraycopy(tweak, 0, data, offset, tweakSize);
            offset += tweakSize;
        }

        int p1 = keynbr;
        int p2 = bypass_flag? 0x01 : 0x00;

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_TAPROOT_TWEAK_PRIVKEY, p1, p2, data);
        logger.fine("SATOCHIPLIB: C-APDU TaprootTweakPrivateKey: " + describe(plainApdu));
        APDUResponse rapdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU TaprootTweakPrivateKey: " + describe(rapdu));
        // check response for error
        rapdu.checkOK();

        // parse & return response
        byte[] rapdu_bytes = rapdu.getData();
        int pubkey_size = 256*rapdu_bytes[0] + rapdu_bytes[1];
        byte[] pubkey_bytes = new byte[pubkey_size];
        System.arraycopy(rapdu_bytes, 2, pubkey_bytes, 0, pubkey_size);
        return pubkey_bytes;
    }

    /**
     * Signs a hash using Schnorr algorithm as specified in BIP340.
     * See https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki.
     *
     * <p>This method creates a Schnorr signature for a hash using the last
     * tweaked key. </p>
     *
     * <p>Card exception codes:</p>
     * <ul>
     *    <li>9C06 SW_UNAUTHORIZED</li>
     *    <li>9C4A SW_FEATURE_DISABLED</li>
     *    <li>6700 SW_WRONG_LENGTH</li>
     *    <li>9C09 SW_INCORRECT_ALG</li>
     *    <li>9C0B SW_SIGNATURE_INVALID</li>
     * </ul>
     *
     * @param txhash the 32-byte hash to sign
     * @param chalresponse optional 20-byte 2FA challenge response, or null
     * @return the 64-byte signature
     * @throws IllegalArgumentException if txhash is not 32 bytes or chalresponse is not 20 bytes or null
     * @throws APDUException if command APDU fails
     * @see #cardBip32GetExtendedKey(String, Byte, Integer)
     * @see #cardTaprootTweakPrivateKey(int, byte[], Boolean)
     *
     */
    public byte[] cardSignSchnorrHash(byte[] txhash, byte[] chalresponse) throws Exception {

        byte[] data;
        if (txhash.length != 32) {
            throw new IllegalArgumentException("Wrong txhash length (should be 32)");
        }
        if (chalresponse == null) {
            data = new byte[32];
            System.arraycopy(txhash, 0, data, 0, txhash.length);
        } else if (chalresponse.length == 20) {
            data = new byte[32 + 2 + 20];
            int offset = 0;
            System.arraycopy(txhash, 0, data, offset, txhash.length);
            offset += 32;
            data[offset++] = (byte) 0x80; // 2 middle bytes for 2FA flag
            data[offset++] = (byte) 0x00;
            System.arraycopy(chalresponse, 0, data, offset, chalresponse.length);
        } else {
            throw new IllegalArgumentException("Wrong challenge-response length (should be 20)");
        }
        APDUCommand plainApdu = new APDUCommand(0xB0, INS_SIGN_SCHNORR_HASH, 0x00, 0x00, data);

        logger.fine("SATOCHIPLIB: C-APDU cardSignSchnorrHash: " + describe(plainApdu));
        APDUResponse rapdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardSignSchnorrHash: " + describe(rapdu));
        // check response for error
        rapdu.checkOK();

        // parse & return response
        return rapdu.getData(); // return signature as 64 bytes
    }

    /**
     *
     * This function generate a MuSig2 nonce for the currently available private key stored in the Satochip.
     * Generation is based on the BIP-0327 specification: https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki.
     *
     * A private key must first be available, either from a keyslot or
     * derived from a BIP32 seed using getBIP32ExtendedKey().
     *
     * The function returns the corresponding public nonce (pubnonce) and the encrypted secret nonce blob (secnonce).
     * The encrypted secnonce is returned by the chip for later use during the signing phase.
     *
     * <p>Card exception codes:</p>
     * <ul>
     *    <li>9C06 SW_UNAUTHORIZED</li>
     *    <li>9C4A SW_FEATURE_DISABLED</li>
     *    <li>9C44 SW_BIP327_WRONG_SECNONCE</li>
     *    <li>9C10 SW_INCORRECT_P1</li>
     *    <li>9C14 SW_BIP32_UNINITIALIZED_SEED</li>
     *    <li>9C09 SW_INCORRECT_ALG</li>
     *    <li>6700  SW_WRONG_LENGTH</li>
     *    <li>9C0F SW_INVALID_PARAMETER</li>
     *    <li>9C46 SW_BIP327_COUNTER_OVERFLOW</li>
     * </ul>
     *
     * @param keynbr the key to use (0xFF for bip32 extended key)
     * @param aggpk the x-only aggregate public key
     * @param msg the message (should be 127-bytes or less)
     * @param extra auxiliary input (should be 127-bytes or less)
     * @return array containing [pubnonce, encrypted_sec_nonce]
     * @throws IllegalArgumentException
     * @throws APDUException if command APDU fails
     * @see #cardBip32GetExtendedKey(String, Byte, Integer)
     *
     */
    public byte[][] cardMusig2GenerateNonce(int keynbr, byte[] aggpk, byte[] msg, byte[] extra) throws APDUException {

        // check inputs
        if (aggpk.length != 32) {
            throw new IllegalArgumentException("Wrong aggpk length (should be 32)");
        }
        if (msg.length > 127) {
            throw new IllegalArgumentException("Wrong msg length (should max 127)");
        }
        if (extra.length > 127) {
            throw new IllegalArgumentException("Wrong extra length (should max 127)");
        }
        if (aggpk.length + msg.length + extra.length > 250) {
            throw new IllegalArgumentException("Wrong inputs total length (should max 250)");
        }

        // OP_INIT: recover pubnonce

        // data: [aggpk_size(1b) | aggpk | msg_size (1b) | msg | extra_size(1b) | extra_bytes]
        int data_size = 3+aggpk.length+msg.length+extra.length;
        byte[] data = new byte[data_size];
        int offset = 0;
        data[offset++] = (byte) aggpk.length;
        System.arraycopy(aggpk, 0, data, offset, aggpk.length);
        offset+=aggpk.length;
        data[offset++] = (byte) msg.length;
        System.arraycopy(msg, 0, data, offset, msg.length);
        offset+=msg.length;
        data[offset++] = (byte) extra.length;
        System.arraycopy(extra, 0, data, offset, extra.length);
        offset+=extra.length;

        int p1 = keynbr;
        int p2 = 0x01; // OP_INIT

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_MUSIG2_GENERATE_NONCE, p1, p2, data);
        logger.fine("SATOCHIPLIB: C-APDU Musig2GenerateNonce (OP_INIT): " + describe(plainApdu));
        APDUResponse rapdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU Musig2GenerateNonce (OP_INIT): " + describe(rapdu));
        // check response for error
        rapdu.checkOK();

        // parse response
        byte[] pubnonce_bytes = rapdu.getData();

        // OP_FINALIZE: recover encrypted_secnonce
        p2 = 0x03; // OP_FINALIZE
        plainApdu = new APDUCommand(0xB0, INS_MUSIG2_GENERATE_NONCE, p1, p2, new byte[0]);
        logger.fine("SATOCHIPLIB: C-APDU Musig2GenerateNonce (OP_FINALIZE): " + describe(plainApdu));
        rapdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU Musig2GenerateNonce (OP_FINALIZE): " + describe(rapdu));
        // check response for error
        rapdu.checkOK();

        // parse response
        byte[] encrypted_secnonce_bytes = rapdu.getData();

        // return pubnonce, secnonce
        return new byte[][] {pubnonce_bytes, encrypted_secnonce_bytes};
    }

    /**
     * This function generate a MuSig2 signature for the specified private key stored in the Satochip.
     * The specified private key comes either from a keyslot or derived from a BIP32 seed using cardGetBIP32ExtendedKey().
     * The signature is computed based on secnonce and intermediate values b, ea, R_evenness and ggac.
     * Signature is based on the BIP-0327 specification: https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki.
     *
     * The function returns the partial psig signature for corresponding key and given secnonce & session context.
     *
     * <p>Card exception codes:</p>
     * <ul>
     *    <li>9C06 SW_UNAUTHORIZED</li>
     *    <li>9C4A SW_FEATURE_DISABLED</li>
     *    <li>6700  SW_WRONG_LENGTH</li>
     *    <li>9C44 SW_BIP327_WRONG_SECNONCE</li>
     *    <li>9C47 SW_BIP327_INVALID_ID</li>
     *    <li>9C10 SW_INCORRECT_P1</li>
     *    <li>9C14 SW_BIP32_UNINITIALIZED_SEED</li>
     *    <li>9C09 SW_INCORRECT_ALG</li>
     *    <li>9C45 SW_BIP327_PUBKEY_MISMATCH</li>
     * </ul>
     *
     * @param keynbr the key to use (0xFF for bip32 extended key)
     * @param secnonce the encrypted secnonce previously computed with cardMusig2GenerateNonce()
     * @param ea the result of e multiplied by a in BIP327, where e=int(hashBIP0340/challenge(xbytes(R) || xbytes(Q) || m)) mod n and a=GetSessionKeyAggCoeff(session_ctx, P)
     * @param b from BIP327 Session Context where b=int(hashMuSig/noncecoef(aggnonce || xbytes(Q) || m)) mod n
     * @param r_has_even_y is True is has_even_y(R) for R as defined in BIP327, else False
     * @param ggacc_is_1 is True if ggacc is equal to 1, else False where ggacc=g*gacc
     * @return psig, the partial signature as 32-byte array
     * @throws IllegalArgumentException
     * @throws APDUException if command APDU fails
     * @see #cardMusig2GenerateNonce(int, byte[], byte[], byte[])
     *
     * data (init): [encrypted secnonce(112b) | iv(16b) | mac(16b)]
     * data (finalize): [b(32b) | e*a(32b) | has_even_y(R) (1b) | g*gacc (1b)]
     */
    public byte[] cardMusig2Sign(int keynbr, byte[] secnonce, byte[] b, byte[] ea, Boolean r_has_even_y, Boolean ggacc_is_1) throws APDUException {

        // check inputs
        if (secnonce.length != 144) {
            throw new IllegalArgumentException("Wrong secnonce length (should be 144)");
        }
        if (b.length != 32) {
            throw new IllegalArgumentException("Wrong b length (should be 32)");
        }
        if (ea.length != 32) {
            throw new IllegalArgumentException("Wrong ea length (should be 32)");
        }

        // OP_INIT: import secnonce
        // data: [encrypted secnonce(112b) | iv(16b) | mac(16b)]
        byte[] data = secnonce;
        int ins = INS_MUSIG2_SIGN_HASH;
        int p1 = keynbr;
        int p2 = 0x01; // OP_INIT

        APDUCommand plainApdu = new APDUCommand(0xB0, ins, p1, p2, data);
        logger.fine("SATOCHIPLIB: C-APDU cardMusig2SignHash (OP_INIT): " + describe(plainApdu));
        APDUResponse rapdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardMusig2SignHash (OP_INIT): " + describe(rapdu));
        // check response for error
        rapdu.checkOK();

        // OP_FINALIZE: recover encrypted_secnonce

        // data: [ b(32b)| ea(32b) | R_evenness(1b) | ggacc(1b) ]
        data = new byte[66];
        int offset = 0;
        System.arraycopy(b, 0, data, offset, b.length);
        offset+=b.length;
        System.arraycopy(ea, 0, data, offset, ea.length);
        offset+=ea.length;
        data[offset++] = r_has_even_y? (byte)0x00 : (byte)0x01;
        data[offset++] = ggacc_is_1? (byte)0x01 : (byte)0x00;

        p2 = 0x03; // OP_FINALIZE
        plainApdu = new APDUCommand(0xB0, ins, p1, p2, data);
        logger.fine("SATOCHIPLIB: C-APDU cardMusig2SignHash (OP_FINALIZE): " + describe(plainApdu));
        rapdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardMusig2SignHash (OP_FINALIZE): " + describe(rapdu));
        // check response for error
        rapdu.checkOK();

        // parse response
        byte[] psig = rapdu.getData();

        // return partial sig
        return psig;
    }

    /****************************************
     *               2FA commands            *
     ****************************************/


    /****************************************
     *                SATODIME              *
     ****************************************/

    /**
     * Retrieves the current status of the Satodime device.
     *
     * <p>This method queries the Satodime for its current state including:</p>
     * <ul>
     *   <li>Setup completion status</li>
     *   <li>Unlock counter value</li>
     *   <li>Maximum number of key slots</li>
     *   <li>Individual key slot states</li>
     * </ul>
     *
     * <p>The status is automatically cached in the internal satodimeStatus object
     * and can be accessed via {@link #getSatodimeStatus()}.</p>
     *
     * @return the APDU response containing status information
     * @see SatodimeStatus
     * @see #getSatodimeStatus()
     */
    public APDUResponse satodimeGetStatus() {
        APDUCommand plainApdu = new APDUCommand(0xB0, INS_GET_SATODIME_STATUS, 0x00, 0x00, new byte[0]);

        logger.fine("SATOCHIPLIB: C-APDU satodimeGetStatus: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU satodimeGetStatus: " + describe(respApdu));

        satodimeStatus.updateStatus(respApdu);
        //satodimeStatus= new SatodimeStatus(respApdu);
        //satodimeStatus.setUnlockCounter(satodimeStatus.getUnlockCounter());

        return respApdu;
    }

    /**
     * Retrieves the status of a specific Satodime key slot.
     *
     * <p>This method returns detailed information about a particular key slot including:</p>
     * <ul>
     *   <li>Key status (uninitialized/sealed/unsealed)</li>
     *   <li>Key type and asset information</li>
     *   <li>SLIP-44 coin type</li>
     *   <li>Smart contract details</li>
     *   <li>Token ID information</li>
     *   <li>Additional metadata</li>
     * </ul>
     *
     * @param keyNbr the key slot number to query (0-255)
     * @return the APDU response containing key slot status
     * @see SatodimeKeyslotStatus
     * @see #satodimeGetStatus()
     */
    public APDUResponse satodimeGetKeyslotStatus(int keyNbr) {

        byte keyslot = (byte) (keyNbr % 256);
        APDUCommand plainApdu = new APDUCommand(0xB0, INS_GET_SATODIME_KEYSLOT_STATUS, keyslot, 0x00, new byte[0]);
        logger.fine("SATOCHIPLIB: C-APDU satodimeGetKeyslotStatus: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU satodimeGetKeyslotStatus: " + describe(respApdu));

        return respApdu;
    }

    /**
     * Sets the metadata for a Satodime key slot (part 0 of 2).
     *
     * <p>This method configures the metadata for a key slot including asset type,
     * SLIP-44 coin type, smart contract address, and token ID. This is the first
     * part of the key slot configuration process.</p>
     *
     * <p>The operation requires owner authentication via unlock code generation.
     * Upon successful completion, the unlock counter is automatically incremented.</p>
     *
     * @param keyNbr the key slot number to configure (0-255)
     * @param RFU1 reserved for future use (set to 0)
     * @param RFU2 reserved for future use (set to 0)
     * @param key_asset the asset type (coin=0x01, token=0x10, NFT=0x40, etc.)
     * @param key_slip44 the 4-byte SLIP-44 coin type identifier
     * @param key_contract the 34-byte smart contract address (TLV format)
     * @param key_tokenid the 34-byte token ID (TLV format)
     * @return the APDU response from the configuration command
     * @throws IllegalArgumentException if any parameter has incorrect length
     * @see #satodimeSetKeyslotStatusPart1(int, byte[])
     * @see Constants#MAP_CODE_BY_ASSET
     */
    public APDUResponse satodimeSetKeyslotStatusPart0(int keyNbr, int RFU1, int RFU2, int key_asset, byte[] key_slip44, byte[] key_contract, byte[] key_tokenid) {

        byte keyslot = (byte) (keyNbr % 256);
        // check inputs
        if (key_slip44.length != SIZE_SLIP44) {
            throw new RuntimeException("Wrong key_slip44 size (should be 4)");
        }
        if (key_contract.length != SIZE_CONTRACT) {
            throw new RuntimeException("Wrong key_contract size (should be 34)");
        }
        if (key_tokenid.length != SIZE_TOKENID) {
            throw new RuntimeException("Wrong key_tokenid size (should be 34)");
        }

        // compute unlock code
        byte[] challenge = new byte[5];
        challenge[0] = CLA;
        challenge[1] = INS_SET_SATODIME_KEYSLOT_STATUS;
        challenge[2] = keyslot;
        challenge[3] = (byte) 0x00;
        challenge[4] = (byte) (SIZE_UNLOCK_COUNTER + SIZE_UNLOCK_CODE + 3 + SIZE_SLIP44 + SIZE_CONTRACT + SIZE_TOKENID);
        byte[] unlockCode = satodimeStatus.computeUnlockCode(challenge);
        byte[] data = new byte[unlockCode.length + 3 + SIZE_SLIP44 + SIZE_CONTRACT + SIZE_TOKENID];
        int offset = 0;
        System.arraycopy(unlockCode, 0, data, offset, unlockCode.length);
        offset += unlockCode.length;
        data[offset++] = (byte) RFU1;
        data[offset++] = (byte) RFU2;
        data[offset++] = (byte) key_asset;
        System.arraycopy(key_slip44, 0, data, offset, SIZE_SLIP44);
        offset += SIZE_SLIP44;
        System.arraycopy(key_contract, 0, data, offset, SIZE_CONTRACT);
        offset += SIZE_CONTRACT;
        System.arraycopy(key_tokenid, 0, data, offset, SIZE_TOKENID);
        offset += SIZE_TOKENID;

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_SET_SATODIME_KEYSLOT_STATUS, keyslot, 0x00, data);

        logger.fine("SATOCHIPLIB: C-APDU satodimeSetKeyslotStatusPart0: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU satodimeSetKeyslotStatusPart0: " + describe(respApdu));
        if (respApdu.isOK()) {
            satodimeStatus.incrementUnlockCounter();
        }
        return respApdu;
    }

    /**
     * Sets the additional data for a Satodime key slot (part 1 of 2).
     *
     * <p>This method completes the key slot configuration by setting additional
     * metadata. This must be called after {@link #satodimeSetKeyslotStatusPart0}
     * to complete the key slot setup process.</p>
     *
     * <p>The operation requires owner authentication and increments the unlock counter
     * upon successful completion.</p>
     *
     * @param keyNbr the key slot number to configure (0-255)
     * @param key_data the 66-byte additional metadata (TLV format)
     * @return the APDU response from the configuration command
     * @throws IllegalArgumentException if key_data is not exactly 66 bytes
     * @see #satodimeSetKeyslotStatusPart0(int, int, int, int, byte[], byte[], byte[])
     */
    public APDUResponse satodimeSetKeyslotStatusPart1(int keyNbr, byte[] key_data) {

        byte keyslot = (byte) (keyNbr % 256);
        // check inputs
        if (key_data.length != SIZE_DATA) {
            throw new RuntimeException("Wrong key_data size (should be 66)");
        }

        // compute unlock code
        byte[] challenge = new byte[5];
        challenge[0] = CLA;
        challenge[1] = INS_SET_SATODIME_KEYSLOT_STATUS;
        challenge[2] = keyslot;
        challenge[3] = (byte) 0x01;
        challenge[4] = (byte) (SIZE_UNLOCK_COUNTER + SIZE_UNLOCK_CODE + SIZE_DATA);
        byte[] unlockCode = satodimeStatus.computeUnlockCode(challenge);
        byte[] data = new byte[unlockCode.length + SIZE_DATA];
        int offset = 0;
        System.arraycopy(unlockCode, 0, data, offset, unlockCode.length);
        offset += unlockCode.length;
        System.arraycopy(key_data, 0, data, offset, SIZE_DATA);
        offset += SIZE_DATA;

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_SET_SATODIME_KEYSLOT_STATUS, keyslot, 0x01, data);

        logger.fine("SATOCHIPLIB: C-APDU satodimeSetKeyslotStatusPart1: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU satodimeSetKeyslotStatusPart1: " + describe(respApdu));
        if (respApdu.isOK()) {
            satodimeStatus.incrementUnlockCounter();
        }
        return respApdu;
    }

    /**
     * Retrieves the public key for a specific Satodime key slot.
     *
     * <p>This method returns the public key associated with a key slot without
     * changing the key's state. The public key can be used to verify ownership
     * and generate addresses without revealing the private key.</p>
     *
     * <p>The returned public key is authenticated with a signature from the
     * device's authentication key to prevent tampering.</p>
     *
     * @param keyNbr the key slot number to query (0-255)
     * @return the APDU response containing the authenticated public key
     * @see #satodimeGetPrivkey(int)
     */
    public APDUResponse satodimeGetPubkey(int keyNbr) {

        byte keyslot = (byte) (keyNbr % 256);
        APDUCommand plainApdu = new APDUCommand(0xB0, INS_GET_SATODIME_PUBKEY, keyslot, 0x00, new byte[0]);

        logger.fine("SATOCHIPLIB: C-APDU satodimeGetPubkey: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU satodimeGetPubkey: " + describe(respApdu));

        return respApdu;
    }

    /**
     * Retrieves the private key for a specific Satodime key slot.
     *
     * <p>This method returns the private key and entropy data for a key slot without
     * changing the key's state. This operation requires owner authentication via
     * unlock code and increments the unlock counter upon success.</p>
     *
     * <p><strong>Security Warning:</strong> The private key provides full control
     * over associated cryptocurrency assets. Handle with extreme care and ensure
     * secure storage.</p>
     *
     * <p>The response includes:</p>
     * <ul>
     *   <li>Entropy data used to generate the key</li>
     *   <li>32-byte private key</li>
     *   <li>Authentication signature</li>
     * </ul>
     *
     * @param keyNbr the key slot number to query (0-255)
     * @return the APDU response containing the private key and entropy
     * @see #satodimeGetPubkey(int)
     * @see #satodimeUnsealKey(int)
     */
    public APDUResponse satodimeGetPrivkey(int keyNbr) {

        byte keyslot = (byte) (keyNbr % 256);

        // compute unlock code
        byte[] challenge = new byte[5];
        challenge[0] = CLA;
        challenge[1] = INS_GET_SATODIME_PRIVKEY;
        challenge[2] = keyslot;
        challenge[3] = (byte) 0x00;
        challenge[4] = (byte) (SIZE_UNLOCK_COUNTER + SIZE_UNLOCK_CODE);
        byte[] unlockCode = satodimeStatus.computeUnlockCode(challenge);

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_GET_SATODIME_PRIVKEY, keyslot, 0x00, unlockCode);

        logger.fine("SATOCHIPLIB: C-APDU satodimeGetPrivkey: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU satodimeGetPrivkey: " + describe(respApdu));
        if (respApdu.isOK()) {
            satodimeStatus.incrementUnlockCounter();
        }
        return respApdu;
    }

    /**
     * Seals a Satodime key slot with user-provided entropy.
     *
     * <p>This method transitions a key slot from uninitialized to sealed state.
     * When sealed, a key is generated using a combination of user entropy,
     * device entropy, and the authentication key coordinate.</p>
     *
     * <p>The sealing process:</p>
     * <ol>
     *   <li>Combines user entropy with device-generated entropy</li>
     *   <li>Generates a cryptographic key pair</li>
     *   <li>Transitions the slot to sealed state</li>
     *   <li>Increments the unlock counter</li>
     * </ol>
     *
     * <p>Once sealed, the key can be retrieved via {@link #satodimeGetPubkey(int)}
     * but the private key remains protected until unsealing.</p>
     *
     * @param keyNbr the key slot number to seal (0-255)
     * @param entropy_user the 32-byte user-provided entropy for key generation
     * @return the APDU response from the sealing operation
     * @throws IllegalArgumentException if entropy_user is not exactly 32 bytes
     * @see #satodimeUnsealKey(int)
     * @see #satodimeResetKey(int)
     */
    public APDUResponse satodimeSealKey(int keyNbr, byte[] entropy_user) {

        byte keyslot = (byte) (keyNbr % 256);

        // compute unlock code
        byte[] challenge = new byte[5];
        challenge[0] = CLA;
        challenge[1] = INS_SEAL_SATODIME_KEY;
        challenge[2] = keyslot;
        challenge[3] = (byte) 0x00;
        challenge[4] = (byte) (SIZE_UNLOCK_COUNTER + SIZE_UNLOCK_CODE + SIZE_ENTROPY);
        byte[] unlockCode = satodimeStatus.computeUnlockCode(challenge);
        byte[] data = new byte[unlockCode.length + entropy_user.length];
        System.arraycopy(unlockCode, 0, data, 0, unlockCode.length);
        System.arraycopy(entropy_user, 0, data, unlockCode.length, entropy_user.length);

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_SEAL_SATODIME_KEY, keyslot, 0x00, data);

        logger.fine("SATOCHIPLIB: C-APDU satodimeSealKey: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU satodimeSealKey: " + describe(respApdu));
        if (respApdu.isOK()) {
            satodimeStatus.incrementUnlockCounter();
        }
        return respApdu;
    }

    /**
     * Unseals a Satodime key slot, making the private key accessible.
     *
     * <p>This method transitions a key slot from sealed to unsealed state, making
     * the private key accessible via {@link #satodimeGetPrivkey(int)}. This is
     * typically the final step before spending associated cryptocurrency assets.</p>
     *
     * <p><strong>Security Implications:</strong> Once unsealed, the private key
     * becomes accessible and the bearer bond value can be claimed. This operation
     * should only be performed when ready to transfer ownership or spend assets.</p>
     *
     * <p>The operation requires owner authentication and increments the unlock counter.</p>
     *
     * @param keyNbr the key slot number to unseal (0-255)
     * @return the APDU response from the unsealing operation
     * @see #satodimeSealKey(int, byte[])
     * @see #satodimeGetPrivkey(int)
     */
    public APDUResponse satodimeUnsealKey(int keyNbr) {

        byte keyslot = (byte) (keyNbr % 256);

        // compute unlock code
        byte[] challenge = new byte[5];
        challenge[0] = CLA;
        challenge[1] = INS_UNSEAL_SATODIME_KEY;
        challenge[2] = keyslot;
        challenge[3] = (byte) 0x00;
        challenge[4] = (byte) (SIZE_UNLOCK_COUNTER + SIZE_UNLOCK_CODE);
        byte[] unlockCode = satodimeStatus.computeUnlockCode(challenge);

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_UNSEAL_SATODIME_KEY, keyslot, 0x00, unlockCode);

        logger.fine("SATOCHIPLIB: C-APDU satodimeUnsealKey: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU satodimeUnsealKey: " + describe(respApdu));
        if (respApdu.isOK()) {
            satodimeStatus.incrementUnlockCounter();
        }
        return respApdu;
    }

    /**
     * Resets a Satodime key slot to uninitialized state.
     *
     * <p>This method transitions a key slot from unsealed back to uninitialized state,
     * effectively erasing the key and allowing the slot to be reused with new entropy.
     * This operation can only be performed on unsealed key slots.</p>
     *
     * <p>Use cases for key reset:</p>
     * <ul>
     *   <li>Preparing a slot for new assets after spending</li>
     *   <li>Correcting metadata errors</li>
     *   <li>Reusing slots in testing scenarios</li>
     * </ul>
     *
     * <p>The operation requires owner authentication and increments the unlock counter.</p>
     *
     * @param keyNbr the key slot number to reset (0-255)
     * @return the APDU response from the reset operation
     * @see #satodimeSealKey(int, byte[])
     * @see #satodimeUnsealKey(int)
     */
    public APDUResponse satodimeResetKey(int keyNbr) {

        byte keyslot = (byte) (keyNbr % 256);

        // compute unlock code
        byte[] challenge = new byte[5];
        challenge[0] = CLA;
        challenge[1] = INS_RESET_SATODIME_KEY;
        challenge[2] = keyslot;
        challenge[3] = (byte) 0x00;
        challenge[4] = (byte) (SIZE_UNLOCK_COUNTER + SIZE_UNLOCK_CODE);
        byte[] unlockCode = satodimeStatus.computeUnlockCode(challenge);

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_RESET_SATODIME_KEY, keyslot, 0x00, unlockCode);

        logger.fine("SATOCHIPLIB: C-APDU satodimeResetKey: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU satodimeResetKey: " + describe(respApdu));
        if (respApdu.isOK()) {
            satodimeStatus.incrementUnlockCounter();
        }
        return respApdu;
    }

    /**
     * Initiates ownership transfer of the Satodime device.
     *
     * <p>This method prepares the Satodime for transfer to a new owner by generating
     * new unlock credentials. After this operation, the current unlock secret becomes
     * invalid and a new unlock secret is established.</p>
     *
     * <p>Transfer process:</p>
     * <ol>
     *   <li>Current owner calls this method with valid unlock code</li>
     *   <li>Device generates new unlock secret</li>
     *   <li>Old unlock secret becomes invalid</li>
     *   <li>New owner receives device with new unlock secret</li>
     * </ol>
     *
     * <p><strong>Important:</strong> After calling this method, the current unlock
     * secret will no longer work. Ensure the new unlock secret is properly
     * communicated to the new owner.</p>
     *
     * @return the APDU response containing new ownership credentials
     * @see #setSatodimeUnlockSecret(byte[])
     * @see #getSatodimeUnlockSecret()
     */
    public APDUResponse satodimeInitiateOwnershipTransfer() {

        // compute unlock code
        byte[] challenge = new byte[5];
        challenge[0] = CLA;
        challenge[1] = INS_INITIATE_SATODIME_TRANSFER;
        challenge[2] = (byte) 0x00;
        challenge[3] = (byte) 0x00;
        challenge[4] = (byte) (SIZE_UNLOCK_COUNTER + SIZE_UNLOCK_CODE);
        byte[] unlockCode = satodimeStatus.computeUnlockCode(challenge);

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_INITIATE_SATODIME_TRANSFER, 0x00, 0x00, unlockCode);

        logger.fine("SATOCHIPLIB: C-APDU satodimeInitiateOwnershipTransfer: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU satodimeInitiateOwnershipTransfer: " + describe(respApdu));
        if (respApdu.isOK()) {
            satodimeStatus.incrementUnlockCounter();
        }
        return respApdu;
    }

    /****************************************
     *            SEEDKEEPER                *
     ****************************************/

    /**
     * Retrieves the current status of the SeedKeeper applet.
     *
     * <p>This method queries the SeedKeeper for its operational status including:</p>
     * <ul>
     *   <li>Number of stored secrets</li>
     *   <li>Total and available memory</li>
     *   <li>Log information (total and available entries)</li>
     *   <li>Setup completion status</li>
     * </ul>
     *
     * <p>The status information is essential for managing secret storage capacity
     * and monitoring device usage.</p>
     *
     * @return the SeedKeeper status object containing current state information
     * @see SeedkeeperStatus
     * @throws RuntimeException if the SeedKeeper is not properly initialized
     */
    public SeedkeeperStatus seedkeeperGetStatus() {
        APDUCommand plainApdu = new APDUCommand(0xB0, INS_GET_SEEDKEEPER_STATUS, 0x00, 0x00, new byte[0]);

        logger.fine("SATOCHIPLIB: C-APDU seedkeeperGetStatus: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperGetStatus: " + describe(respApdu));
        SeedkeeperStatus seedkeeperStatus = new SeedkeeperStatus();
        seedkeeperStatus.updateStatus(respApdu);

        return seedkeeperStatus;
    }

    /**
     * Generates a random master seed within the SeedKeeper.
     *
     * <p><strong>Deprecated:</strong> This method is only for SeedKeeper v0.1.
     * For SeedKeeper v0.2 and later, use {@link #seedkeeperGenerateRandomSecret}
     * which provides more flexibility and security options.</p>
     *
     * <p>This method generates a cryptographically secure random master seed
     * directly on the device, ensuring the seed never exists in plaintext outside
     * the secure element.</p>
     *
     * @param seedSize the seed size in bytes (16-64 bytes)
     * @param exportRights the export rights policy for the generated secret
     * @param label a human-readable label for the secret
     * @return the secret header containing metadata about the generated seed
     * @throws Exception if seed generation fails or parameters are invalid
     * @see #seedkeeperGenerateRandomSecret
     * @see SeedkeeperExportRights
     * @deprecated Use seedkeeperGenerateRandomSecret for SeedKeeper v0.2+
     */
    public SeedkeeperSecretHeader seedkeeperGenerateMasterseed(int seedSize, SeedkeeperExportRights exportRights, String label) throws Exception {
        byte[] labelBytes = label.getBytes(StandardCharsets.UTF_8);
        byte[] data = new byte[labelBytes.length + 1];
        data[0] = (byte) labelBytes.length;
        System.arraycopy(labelBytes, 0, data, 1, labelBytes.length);

        APDUCommand plainApdu = new APDUCommand(
                0xB0,
                INS_GENERATE_SEEDKEEPER_MASTER_SEED,
                seedSize,
                exportRights.ordinal(),
                data
        );
        logger.fine("SATOCHIPLIB: C-APDU seedkeeperGenerateMasterseed: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperGenerateMasterseed: " + describe(respApdu));

        respApdu.checkOK();
        byte[] response = respApdu.getData();
        int responseLength = response.length;
        int expectedLength = 6;

        if (responseLength < expectedLength) {
            throw new RuntimeException("Wrong response length: " + responseLength + ", expected: " + expectedLength);
        }

        int sid = 256 * (response[0] & 0xFF) + (response[1] & 0xFF);
        byte[] fingerprintBytes = Arrays.copyOfRange(response, 2, 6);
        SeedkeeperSecretHeader header = new SeedkeeperSecretHeader(
                sid,
                SeedkeeperSecretType.MASTERSEED,
                (byte) 0,
                SeedkeeperSecretOrigin.GENERATED_ON_CARD,
                exportRights,
                (byte) 0,
                (byte) 0,
                (byte) 0,
                fingerprintBytes,
                label
        );

        return header;
    }

    /**
     * Generates a random secret of specified type within the SeedKeeper.
     *
     * <p>This method creates cryptographically secure random secrets directly on the
     * device with flexible type and security options. The secret never exists in
     * plaintext outside the secure element during generation.</p>
     *
     * <p>Supported secret types include:</p>
     * <ul>
     *   <li>Master seeds for wallet derivation</li>
     *   <li>BIP39 mnemonics</li>
     *   <li>Private keys</li>
     *   <li>Encryption keys</li>
     *   <li>Passwords and other data</li>
     * </ul>
     *
     * <p>Optional entropy can be provided to contribute to the randomness,
     * and if saveEntropy is true, the entropy will be stored as a separate secret.</p>
     *
     * @param stype the type of secret to generate
     * @param subtype subtype classification for the secret
     * @param size the size of the secret in bytes (16-64)
     * @param saveEntropy whether to save the provided entropy as a separate secret
     * @param entropy additional entropy bytes to mix into generation
     * @param exportRights the export rights policy for the generated secret
     * @param label a human-readable label for the secret
     * @return list of secret headers (main secret and optionally entropy secret)
     * @throws Exception if generation fails or parameters are invalid
     * @see SeedkeeperSecretType
     * @see SeedkeeperExportRights
     */
    public List<SeedkeeperSecretHeader> seedkeeperGenerateRandomSecret(
            SeedkeeperSecretType stype,
            byte subtype,
            byte size,
            boolean saveEntropy,
            byte[] entropy,
            SeedkeeperExportRights exportRights,
            String label
    ) throws Exception {

        if (size < 16 || size > 64) {
            throw new RuntimeException("Wrong secret size size:" + size);
        }

        byte[] labelBytes = label.getBytes(StandardCharsets.UTF_8);
        byte[] saveEntropyByte = new byte[]{saveEntropy ? (byte) 0x01 : (byte) 0x00};
        byte[] data = new byte[3 + labelBytes.length + 1 + entropy.length + 1];

        data[0] = stype.getValue(); // Assuming getValue() returns the byte value
        data[1] = subtype;
        data[2] = saveEntropyByte[0];
        data[3] = (byte) labelBytes.length;
        System.arraycopy(labelBytes, 0, data, 4, labelBytes.length);
        data[4 + labelBytes.length] = (byte) entropy.length;
        System.arraycopy(entropy, 0, data, 5 + labelBytes.length, entropy.length);

        APDUCommand plainApdu = new APDUCommand(
                0xB0, // Assuming getValue() returns the byte value
                INS_GENERATE_SEEDKEEPER_RANDOM_SECRET, // Assuming getValue() returns the byte value
                size,
                exportRights.getValue(), // Assuming getValue() returns the byte value
                data
        );

        logger.fine("SATOCHIPLIB: C-APDU seedkeeperGenerateRandomSecret: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperGenerateRandomSecret: " + describe(respApdu));

        respApdu.checkOK();
        byte[] response = respApdu.getData();
        int responseLength = response.length;
        int expectedLength = saveEntropy ? 12 : 6;

        if (responseLength < expectedLength) {
            throw new Exception("Wrong response length: " + responseLength + ", expected: " + expectedLength);
        }

        int sid = 256 * (response[0] & 0xFF) + (response[1] & 0xFF);
        byte[] fingerprintBytes = Arrays.copyOfRange(response, 2, 6);

        SeedkeeperSecretHeader header = new SeedkeeperSecretHeader(
                sid,
                stype,
                subtype,
                SeedkeeperSecretOrigin.GENERATED_ON_CARD,
                exportRights,
                (byte) 0,
                (byte) 0,
                (byte) 0,
                fingerprintBytes,
                label
        );

        List<SeedkeeperSecretHeader> headers = new ArrayList<>();
        headers.add(header);

        if (responseLength >= 12) {
            int sid2 = 256 * (response[6] & 0xFF) + (response[7] & 0xFF);
            byte[] fingerprint2Bytes = Arrays.copyOfRange(response, 8, 12);

            SeedkeeperSecretHeader header2 = new SeedkeeperSecretHeader(
                    sid2,
                    SeedkeeperSecretType.KEY,
                    (byte) 0x10, // Assuming getValue() returns the byte value
                    SeedkeeperSecretOrigin.GENERATED_ON_CARD,
                    exportRights,
                    (byte) 0,
                    (byte) 0,
                    (byte) 0,
                    fingerprint2Bytes,
                    "entropy"
            );
            headers.add(header2);
        }

        return headers;
    }

    /**
     * Imports a secret into the SeedKeeper with optional encryption.
     *
     * <p>This method allows importing external secrets into the SeedKeeper with
     * support for both plaintext and encrypted import. For large secrets, the
     * data is transmitted in chunks to accommodate APDU size limitations.</p>
     *
     * <p>Import modes:</p>
     * <ul>
     *   <li>Plaintext import - secret transmitted in clear (secure channel protection)</li>
     *   <li>Encrypted import - secret pre-encrypted with device public key</li>
     * </ul>
     *
     * <p>The import process includes integrity verification through fingerprint
     * comparison to ensure data was transmitted correctly.</p>
     *
     * @param secretObject the secret object containing data, metadata, and optional encryption parameters
     * @return the secret header with assigned secret ID
     * @throws Exception if import fails, data is corrupted, or fingerprints don't match
     * @see SeedkeeperSecretObject
     * @see #seedkeeperExportSecret(int, Integer)
     */
    public SeedkeeperSecretHeader seedkeeperImportSecret(
            SeedkeeperSecretObject secretObject
    ) throws Exception {
        logger.fine("SATOCHIPLIB: seedkeeperImportSecret");
        SeedkeeperSecretHeader secretHeader = secretObject.getSecretHeader();
        Integer sidPubKey = (secretObject.getSecretEncryptedParams() != null) ? secretObject.getSecretEncryptedParams().getSidPubkey() : null;
        boolean isSecureExport = sidPubKey != null;
        byte[] secretBytes = secretObject.getSecretBytes();
        int secretPaddedSize = 0;
        if (isSecureExport) {
            secretPaddedSize = secretBytes.length;
        } else {
            int secretSize = secretBytes.length;
            int padSize = 16 - (secretSize) % 16;
            secretPaddedSize = secretSize + padSize;
        }

        List<Byte> dataArray = new ArrayList<>();
        for (byte i : secretHeader.getHeaderBytes()) {
            dataArray.add(i);
        }

        if (isSecureExport) {
            dataArray.add((byte) (sidPubKey >> 8));
            dataArray.add((byte) (sidPubKey & 0xFF));
            if (secretObject.getSecretEncryptedParams() != null) {
                for (byte i : secretObject.getSecretEncryptedParams().getIv()) {
                    dataArray.add(i);
                }
            }
        }
        dataArray.add((byte) ((secretPaddedSize >> 8) & 0xFF));
        dataArray.add((byte) (secretPaddedSize & 0xFF));


        byte[] data = new byte[dataArray.size()];
        for (int i = 0; i < dataArray.size(); i++) {
            data[i] = dataArray.get(i);
        }

        APDUCommand plainApdu = new APDUCommand(
                0xB0,
                INS_IMPORT_SEEDKEEPER_SECRET,
                isSecureExport ? (byte) 0x02 : (byte) 0x01,
                (byte) 0x01,
                data
        );

        logger.fine("SATOCHIPLIB: C-APDU seedkeeperImportSecret before loop: " + describe(plainApdu));
        APDUResponse respApdu = cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperImportSecret before loop: " + describe(respApdu));

        respApdu.checkOK();
        // repeat process
        int chunkSize = 128;
        int secretOffset = 0;
        int secretRemaining = secretBytes.length;

        while (secretRemaining > chunkSize) {
            byte[] chunk = new byte[chunkSize + 2];
            chunk[0] = (byte) (chunkSize >> 8);
            chunk[1] = (byte) (chunkSize & 0xFF);
            System.arraycopy(secretBytes, secretOffset, chunk, 2, chunkSize);
            plainApdu = new APDUCommand(
                    0xB0,
                    INS_IMPORT_SEEDKEEPER_SECRET,
                    isSecureExport ? (byte) 0x02 : (byte) 0x01,
                    (byte) 0x02,
                    chunk
            );

            logger.fine("SATOCHIPLIB: C-APDU seedkeeperImportSecret: " + describe(plainApdu));
            respApdu = this.cardTransmit(plainApdu);
            logger.fine("SATOCHIPLIB: R-APDU seedkeeperImportSecret: " + describe(respApdu));
            respApdu.checkOK();
            secretOffset += chunkSize;
            secretRemaining -= chunkSize;
        }

        byte[] chunk = new byte[secretRemaining + 2];
        chunk[0] = (byte) (secretRemaining >> 8);
        chunk[1] = (byte) (secretRemaining & 0xFF);
        System.arraycopy(secretBytes, secretOffset, chunk, 2, secretRemaining);
        if(isSecureExport && secretObject.getSecretEncryptedParams() != null) {
            byte[] hmacBytes = secretObject.getSecretEncryptedParams().getHmac();
            byte[] hmacChunk = new byte[chunk.length + 1 + hmacBytes.length];
            System.arraycopy(chunk, 0, hmacChunk, 0, chunk.length);
            hmacChunk[chunk.length] = (byte) hmacBytes.length;
            System.arraycopy(hmacBytes, 0, hmacChunk, chunk.length + 1, hmacBytes.length);
            chunk = hmacChunk;
        }

        plainApdu = new APDUCommand(
                0xB0,
                INS_IMPORT_SEEDKEEPER_SECRET,
                isSecureExport ? (byte) 0x02 : (byte) 0x01,
                (byte) 0x03,
                chunk
        );

        logger.fine("SATOCHIPLIB: C-APDU seedkeeperImportSecret: " + describe(plainApdu));
        respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperImportSecret: " + describe(respApdu));
        respApdu.checkOK();

        secretOffset += secretRemaining;
        secretRemaining -= 0;

        byte[] response = respApdu.getData();
        int responseLength = response.length;

        if (responseLength < 6) {
            throw new RuntimeException("Wrong response length: " + responseLength);
        }

        int sid = 256 * (response[0] & 0xFF) + (response[1] & 0xFF);

        byte[] fingerprintFromSeedkeeper = Arrays.copyOfRange(response, 2, 6);
        byte[] fingerprintFromSecret = secretObject.getFingerprintFromSecret();

        if(Arrays.equals(fingerprintFromSecret, fingerprintFromSeedkeeper)) {
            logger.fine("SATOCHIPLIB: seedkeeperImportSecret: secret #" + sid + " imported, fingerprints match");
        } else {
            logger.warning("SATOCHIPLIB: seedkeeperImportSecret: Fingerprints mismatch:" +
                    " expected" + Arrays.toString(fingerprintFromSecret) +
                    "but recovered" +
                    Arrays.toString(fingerprintFromSeedkeeper)
            );
            throw new RuntimeException("Fingerprints mismatch: " +
                    " expected" + Arrays.toString(fingerprintFromSecret) +
                    "but recovered" +
                    Arrays.toString(fingerprintFromSeedkeeper)
            );
        }
        secretHeader.sid = sid;
        return secretHeader;
    }

    /**
     * Exports a secret from the SeedKeeper with optional encryption.
     *
     * <p>This method retrieves a stored secret from the SeedKeeper. The secret can be
     * exported in plaintext (protected by secure channel) or encrypted with a public key
     * for secure transfer between devices.</p>
     *
     * <p>Export modes:</p>
     * <ul>
     *   <li>Plaintext export (sidPubKey = null) - secret returned in clear over secure channel</li>
     *   <li>Encrypted export (sidPubKey provided) - secret encrypted with specified public key</li>
     * </ul>
     *
     * <p>For large secrets, the data is retrieved in chunks. The method includes integrity
     * verification for plaintext exports to ensure data correctness.</p>
     *
     * @param sid the secret ID to export
     * @param sidPubKey optional secret ID of public key for encryption, or null for plaintext
     * @return the secret object containing data, metadata, and encryption parameters
     * @throws Exception if export fails, secret not found, or export not permitted
     * @see #seedkeeperImportSecret(SeedkeeperSecretObject)
     * @see SeedkeeperExportRights
     */
    public SeedkeeperSecretObject seedkeeperExportSecret(
            int sid,
            Integer sidPubKey
    ) throws Exception {
        logger.fine("SATOCHIPLIB: seedkeeperExportSecret");
        boolean isSecureExport = sidPubKey != null;
        List<Byte> dataArray = new ArrayList<>();
        dataArray.add((byte) (sid >> 8));
        dataArray.add((byte) (sid & 0xFF));
        if (sidPubKey != null) {
            dataArray.add((byte) (sidPubKey >> 8));
            dataArray.add((byte) (sidPubKey & 0xFF));
        }

        // Convert List<Byte> to byte[]
        byte[] data = new byte[dataArray.size()];
        for (int i = 0; i < dataArray.size(); i++) {
            data[i] = dataArray.get(i);
        }

        APDUCommand plainApdu = new APDUCommand(
                0xB0,
                INS_EXPORT_SEEDKEEPER_SECRET,
                isSecureExport ? (byte) 0x02 : (byte) 0x01,
                (byte) 0x01,
                data
        );

        logger.fine("SATOCHIPLIB: C-APDU seedkeeperExportSecret: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperExportSecret: " + describe(respApdu));

        respApdu.checkOK();

        byte[] response = respApdu.getData();
        SeedkeeperSecretHeader header = new SeedkeeperSecretHeader(response);

        byte[] iv = new byte[0];
        if (isSecureExport) {
            iv = new byte[16];
            System.arraycopy(response, response.length - 16, iv, 0, 16);
        }

        // OP_PROCESS
        List<Byte> secretBytes = new ArrayList<>();
        int sigSize = 0;
        List<Byte> sigBytes = new ArrayList<>();
        while (true) {
            plainApdu = new APDUCommand(
                    0xB0,
                    INS_EXPORT_SEEDKEEPER_SECRET,
                    isSecureExport ? (byte) 0x02 : (byte) 0x01,
                    (byte) 0x02,
                    new byte[0]
            );
            logger.fine("SATOCHIPLIB: C-APDU seedkeeperExportSecret: " + describe(plainApdu));
            respApdu = this.cardTransmit(plainApdu);
            logger.fine("SATOCHIPLIB: R-APDU seedkeeperExportSecret: " + describe(respApdu));
            respApdu.checkOK();


            // parse response
            response = respApdu.getData();
            int responseSize = response.length;
            int chunkSize = 256 * (response[0] & 0xFF) + (response[1] & 0xFF);
            for (int i = 2; i < 2 + chunkSize; i++) {
                secretBytes.add(response[i]);
            }

            // check if last chunk
            if (chunkSize + 2 < responseSize) {
                int offset = chunkSize + 2;
                sigSize = 256 * (response[offset] & 0xFF) + (response[offset + 1] & 0xFF);
                offset += 2;
                for (int i = offset; i < offset + sigSize; i++) {
                    sigBytes.add(response[i]);
                }
                break;
            }
        }
        // create secretObject
        byte[] sigByteArray = new byte[sigBytes.size()];
        for (int i = 0; i < sigBytes.size(); i++) {
            sigByteArray[i] = sigBytes.get(i);
        }
        SeedkeeperSecretEncryptedParams secretEncryptedParams = isSecureExport ? new SeedkeeperSecretEncryptedParams(sidPubKey, iv, sigByteArray) : null;
        byte[] secretBytesArray = new byte[secretBytes.size()];
        for (int i = 0; i < secretBytes.size(); i++) {
            secretBytesArray[i] = secretBytes.get(i);
        }
        SeedkeeperSecretObject secretObject = new SeedkeeperSecretObject(secretBytesArray, header, isSecureExport, secretEncryptedParams);

        // check fingerprint (only possible for plaintext export)
        if (!isSecureExport) {
            byte[] fingerprintFromSeedkeeper = header.fingerprintBytes;
            byte[] fingerprintFromSecret = secretObject.getFingerprintFromSecret();

            if (Arrays.equals(fingerprintFromSecret, fingerprintFromSeedkeeper)) {
                logger.fine("SATOCHIPLIB: seedkeeperExportSecret: fingerprints match");
            } else {
                logger.warning("SATOCHIPLIB: seedkeeperExportSecret: fingerprint mismatch: expected " +
                        Arrays.toString(fingerprintFromSecret) + " but recovered " +
                        Arrays.toString(fingerprintFromSeedkeeper));
            }
        }

        return secretObject;
    }

    /**
     * Exports a secret from SeedKeeper encrypted for import into Satochip.
     *
     * <p>This specialized export method prepares a secret for secure transfer to a
     * Satochip device. The secret is encrypted using the Satochip's public key and
     * includes all necessary parameters for import.</p>
     *
     * <p>The exported data includes:</p>
     * <ul>
     *   <li>Secret header with metadata</li>
     *   <li>Initialization vector (IV) for encryption</li>
     *   <li>Encrypted secret data</li>
     *   <li>HMAC for authenticity verification</li>
     * </ul>
     *
     * <p>This method is typically used for migrating secrets between SeedKeeper
     * and Satochip devices securely.</p>
     *
     * @param sid the secret ID to export from SeedKeeper
     * @param sidPubKey the secret ID of the Satochip's trusted public key
     * @return the encrypted secret object ready for Satochip import
     * @throws Exception if export fails or encryption parameters are invalid
     * @see #seedkeeperExportSecret(int, Integer)
     */
    public SeedkeeperSecretObject seedkeeperExportSecretToSatochip(
            int sid,
            Integer sidPubKey
    ) throws Exception {
        logger.fine("SATOCHIPLIB: seedkeeperExportSecretToSatochip");
        byte[] data = new byte[] {
                (byte) (sid >> 8), (byte) (sid % 256),
                (byte) (sidPubKey >> 8), (byte) (sidPubKey % 256)
        };

        APDUCommand plainApdu = new APDUCommand(
                0xB0,
                INS_EXPORT_SEEDKEEPER_SECRET_TO_SATOCHIP,
                (byte) 0x00,
                (byte) 0x00,
                data
        );

        logger.fine("SATOCHIPLIB: C-APDU seedkeeperExportSecret: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperExportSecret: " + describe(respApdu));

        respApdu.checkOK();

        // return: [ id(2b) | header(13b) | IV(16b) | encrypted_secret_size(2b) | encrypted_secret | hmac_size(2b) | hmac(20b) ]
        // parse header
        byte[] response = respApdu.getData();
        SeedkeeperSecretHeader secretHeader = new SeedkeeperSecretHeader(response);

        int offset = 15;
        byte[] iv = Arrays.copyOfRange(response, offset, offset + 16);
        offset += 16;

        int secretSize = (response[offset] & 0xFF) * 256 + (response[offset + 1] & 0xFF);
        offset += 2;

        byte[] secretBytes = Arrays.copyOfRange(response, offset, offset + secretSize);
        offset += secretSize;

        int hmacSize = (response[offset] & 0xFF) * 256 + (response[offset + 1] & 0xFF);
        offset += 2;

        byte[] hmacBytes = Arrays.copyOfRange(response, offset, offset + hmacSize);

        // secretObject
        SeedkeeperSecretEncryptedParams secretParams = new SeedkeeperSecretEncryptedParams(sidPubKey, iv, hmacBytes);


        return new SeedkeeperSecretObject(secretBytes, secretHeader, true, secretParams);
    }

    /**
     * Derives data from a Seedkeeper master password secret ({@link SeedkeeperSecretType#MASTER_PASSWORD}).
     *
     * <p>The card computes {@code HMAC-SHA512(key = salt, message = master_password)} and signs the
     * result with its authentikey. The signature is verified here: the derived bytes are never
     * returned unchecked. Each derivation increments the export counter of the secret.</p>
     *
     * <p>Derivation requires a PIN-verified session, and a master password whose export rights
     * allow plaintext export ({@code 0x01}): otherwise the card returns {@code 0x9C31}.</p>
     *
     * @param sid the secret id of the master password
     * @param salt the HMAC key, 1 to 128 bytes
     * @return the 64 derived bytes
     * @throws APDUException if the card returns an error status word, e.g. 0x9C31 (derivation not
     *         allowed by the export rights), 0x9C08 (secret not found) or 0x6D00 (not supported)
     * @throws IllegalArgumentException if the salt size is invalid
     * @throws RuntimeException if the response is malformed or its signature does not match the authentikey
     */
    public byte[] seedkeeperDeriveMasterPassword(int sid, byte[] salt) throws APDUException {
        logger.fine("SATOCHIPLIB: seedkeeperDeriveMasterPassword");
        if (salt == null || salt.length == 0 || salt.length > 128) {
            throw new IllegalArgumentException("Wrong salt size: " + (salt == null ? 0 : salt.length) + " (1 to 128 bytes)");
        }
        // the response signature is checked below, which needs the authentikey
        byte[] pubkey = getAuthentikey();

        byte[] data = new byte[3 + salt.length];
        data[0] = (byte) (sid >> 8);
        data[1] = (byte) (sid & 0xFF);
        data[2] = (byte) salt.length;
        System.arraycopy(salt, 0, data, 3, salt.length);

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_DERIVE_SEEDKEEPER_MASTER_PASSWORD, 0x01, 0x00, data);
        logger.fine("SATOCHIPLIB: C-APDU seedkeeperDeriveMasterPassword: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperDeriveMasterPassword: sw=" + respApdu.getSw()); // never log derived data
        respApdu.checkOK();

        // response: [size(2b) | derived_data | sig_size(2b) | sig]
        byte[] response = respApdu.getData();
        if (response.length < 2) {
            throw new RuntimeException("Wrong response length: " + response.length);
        }
        int derivedSize = ((response[0] & 0xFF) << 8) + (response[1] & 0xFF);
        int offset = 2 + derivedSize;
        if (response.length < offset + 2) {
            throw new RuntimeException("Wrong response length: " + response.length);
        }
        int sigSize = ((response[offset] & 0xFF) << 8) + (response[offset + 1] & 0xFF);
        if (response.length < offset + 2 + sigSize) {
            throw new RuntimeException("Wrong response length: " + response.length);
        }
        byte[] signedData = Arrays.copyOfRange(response, 0, offset);
        byte[] sig = Arrays.copyOfRange(response, offset + 2, offset + 2 + sigSize);
        if (!parser.verifySig(signedData, sig, pubkey)) {
            throw new RuntimeException("seedkeeperDeriveMasterPassword: signature does not match the authentikey");
        }
        return Arrays.copyOfRange(response, 2, offset);
    }

    /**
     * Permanently deletes a secret from the SeedKeeper.
     *
     * <p>This method removes a secret and all its associated metadata from the
     * SeedKeeper storage. The operation is irreversible and frees up storage
     * space for new secrets.</p>
     *
     * <p><strong>Warning:</strong> This operation permanently destroys the secret.
     * Ensure the secret is properly backed up if recovery might be needed.</p>
     *
     * <p>Use cases for secret reset:</p>
     * <ul>
     *   <li>Removing obsolete or unused secrets</li>
     *   <li>Cleaning up storage space</li>
     *   <li>Removing compromised secrets</li>
     *   <li>Managing secret lifecycle</li>
     * </ul>
     *
     * <p><strong>Compatibility:</strong> Seedkeeper v0.2 and higher.</p>
     *
     * @param sid the secret ID to delete
     * @return the APDU response confirming deletion
     * @throws APDUException if deletion fails or secret doesn't exist
     * @see #seedkeeperListSecretHeaders()
     */
    public APDUResponse seedkeeperResetSecret(int sid) throws APDUException {
        logger.fine("SATOCHIPLIB: seedkeeperResetSecret");

        byte[] data = new byte[]{
                (byte) (sid >> 8), (byte) (sid % 256)
        };
        APDUCommand plainApdu = new APDUCommand(
                0xB0,
                INS_RESET_SEEDKEEPER_SECRET,
                (byte) 0x00,
                (byte) 0x00,
                data
        );
        logger.fine("SATOCHIPLIB: C-APDU seedkeeperResetSecret: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperResetSecret: " + describe(respApdu));

        respApdu.checkOK();

        return respApdu;
    }

    /**
     * Retrieves a list of all secret headers stored in the SeedKeeper.
     *
     * <p>This method returns metadata about all secrets without revealing the actual
     * secret data. The headers include information such as:</p>
     * <ul>
     *   <li>Secret ID and type</li>
     *   <li>Creation date and origin</li>
     *   <li>Export rights and usage counters</li>
     *   <li>Fingerprint for integrity verification</li>
     *   <li>Human-readable labels</li>
     * </ul>
     *
     * <p>This method is useful for:</p>
     * <ul>
     *   <li>Inventory management of stored secrets</li>
     *   <li>Displaying secret lists to users</li>
     *   <li>Checking available storage space</li>
     *   <li>Auditing secret usage</li>
     * </ul>
     *
     * @return list of secret headers for all stored secrets
     * @throws Exception if retrieval fails or SeedKeeper is not initialized
     * @see SeedkeeperSecretHeader
     * @see #seedkeeperGetStatus()
     */
    public List<SeedkeeperSecretHeader> seedkeeperListSecretHeaders() throws Exception {
        logger.fine("SATOCHIPLIB: seedkeeperListSecretHeaders");

        List<SeedkeeperSecretHeader> secretHeaders = new ArrayList<>();
        byte[] data = new byte[]{};
        APDUCommand plainApdu = new APDUCommand(
                0xB0,
                INS_LIST_SEEDKEEPER_SECRET_HEADERS,
                (byte) 0x00,
                (byte) 0x01,
                data
        );
        logger.fine("SATOCHIPLIB: C-APDU seedkeeperListSecretHeaders: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperListSecretHeaders: " + describe(respApdu));

        // return early for empty cards
        if (respApdu.getSw1() == 0x9C && respApdu.getSw2() == 0x12){
            return secretHeaders;
        }

        respApdu.checkOK();

        while(respApdu.getSw1() == 0x90 && respApdu.getSw2() == 0x00) {
            byte[] response = respApdu.getData();
            SeedkeeperSecretHeader secretHeader = new SeedkeeperSecretHeader(response);
            secretHeaders.add(secretHeader);
            plainApdu = new APDUCommand(
                    0xB0,
                    INS_LIST_SEEDKEEPER_SECRET_HEADERS,
                    (byte) 0x00,
                    (byte) 0x02,
                    data
            );
            logger.fine("SATOCHIPLIB: C-APDU seedkeeperListSecretHeaders: " + describe(plainApdu));
            respApdu = this.cardTransmit(plainApdu);
            logger.fine("SATOCHIPLIB: R-APDU seedkeeperListSecretHeaders: " + describe(respApdu));

        }

        return secretHeaders;
    }

    /**
     * Retrieves operation logs from the SeedKeeper for auditing purposes.
     *
     * <p>This method returns a list of logged operations performed on the SeedKeeper.
     * Logs provide an audit trail of device usage and can help with security monitoring
     * and troubleshooting.</p>
     *
     * <p>Log entries typically include:</p>
     * <ul>
     *   <li>Operation type (import, export, generate, etc.)</li>
     *   <li>Secret IDs involved</li>
     *   <li>Operation status/result</li>
     *   <li>Timestamp information</li>
     * </ul>
     *
     * <p>The method can retrieve either just the latest log entry or all available
     * log entries depending on the printAll parameter.</p>
     *
     * @param printAll if true, retrieve all available logs; if false, retrieve only the latest
     * @return list of log entries from the SeedKeeper
     * @throws Exception if log retrieval fails or SeedKeeper is not initialized
     * @see SeedkeeperLog
     * @see #seedkeeperGetStatus()
     */
    public List<SeedkeeperLog> seedkeeperPrintLogs(Boolean printAll) throws Exception {
        boolean isPrintingAll = (printAll != null) ? printAll : true;
        byte[] data = new byte[]{};
        APDUCommand plainApdu = new APDUCommand(
                0xB0,
                INS_PRINT_SEEDKEEPER_LOGS,
                (byte) 0x00,
                (byte) 0x01,
                data
        );
        logger.fine("SATOCHIPLIB: C-APDU seedkeeperPrintLogs: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU seedkeeperPrintLogs: " + describe(respApdu));

        respApdu.checkOK();
        byte[] response = respApdu.getData();
        // first log
        List<SeedkeeperLog> logs = new ArrayList<>();
        SeedkeeperLog log;
        int nbTotalLogs = 0;
        int nbAvailLogs = 0;
        if (respApdu.getSw1() == 0x90 && respApdu.getSw2() == 0x00) {
            nbTotalLogs = (response[0] & 0xFF) * 256 + (response[1] & 0xFF);
            nbAvailLogs = (response[2] & 0xFF) * 256 + (response[3] & 0xFF);
            logger.fine("SATOCHIPLIB: seedkeeperPrintLogs: nbTotalLogs: " + nbTotalLogs);
            logger.fine("SATOCHIPLIB: seedkeeperPrintLogs: nbAvailLogs: " + nbAvailLogs);
            if (response.length >= 4 + SeedkeeperLog.LOG_SIZE) {
                log = new SeedkeeperLog(Arrays.copyOfRange(response, 4, 4 + SeedkeeperLog.LOG_SIZE));
                logs.add(log);
                logger.fine("SATOCHIPLIB: seedkeeperPrintLogs: latest log: " + log);
            } else {
                logger.fine("SATOCHIPLIB: seedkeeperPrintLogs: no logs available");
            }
        } else if (respApdu.getSw1() == 0x9C && respApdu.getSw2() == 0x04) {
            logger.warning("SATOCHIPLIB: seedkeeperPrintLogs: no logs: Seedkeeper is" +
                    " not initialized!");
        } else {
            logger.warning("SATOCHIPLIB: seedkeeperPrintLogs: unexpected error during" +
                    " object listing (code " + respApdu.getSw() + ")");
        }

        // next logs
        int counter = 0;
        while (printAll && respApdu.getSw1() == 0x90 && respApdu.getSw2() == 0x00) {
            plainApdu = new APDUCommand(
                    0xB0,
                    INS_PRINT_SEEDKEEPER_LOGS,
                    (byte) 0x00,
                    (byte) 0x02,
                    data
            );
            logger.fine("SATOCHIPLIB: C-APDU seedkeeperPrintLogs: " + describe(plainApdu));
            respApdu = this.cardTransmit(plainApdu);
            logger.fine("SATOCHIPLIB: R-APDU seedkeeperPrintLogs: " + describe(respApdu));
            response = respApdu.getData();
            if (respApdu.getSw1() != 0x90 || respApdu.getSw2() != 0x00) {
                logger.warning("SATOCHIPLIB: seedkeeperPrintLogs: Error during log printing: (code " + respApdu.getSw() + ")");
                break;
            }
            if (response.length == 0) {
                break;
            }
            // parse response (can contain multiple logs)
            while (response.length >= SeedkeeperLog.LOG_SIZE) {
                log = new SeedkeeperLog(Arrays.copyOfRange(response, 0, SeedkeeperLog.LOG_SIZE));
                logs.add(log);
                response = Arrays.copyOfRange(response, SeedkeeperLog.LOG_SIZE, response.length);

                counter += 1;
                if (counter > 100) { // safe break; should never happen
                    logger.warning("SATOCHIPLIB: seedkeeperPrintLogs: Counter exceeded during log printing: " + counter);
                    break;
                }
            }
        } // while

        // todo: maybe return an object?
//        Object result = new Object(logs, nbTotalLogs, nbAvailLogs);
//        result.add(logs);
//        result.add(nbTotalLogs);
//        result.add(nbAvailLogs);
//        return result;

        return logs;
    }


    /****************************************
     *             SATOCASH                 *
     ****************************************/

    /**
     * Retrieves the current status of the Satocash applet.
     *
     * <p>This method queries the Satocash for its current state including:</p>
     * <ul>
     *   <li>Setup completion status</li>
     *   <li>Seed initialization status</li>
     *   <li>Protocol and applet version information</li>
     *   <li>PIN retry counters</li>
     *   <li>Number of mints, keysets, and proofs</li>
     *   <li>Memory usage statistics</li>
     * </ul>
     *
     * <p>The status is automatically cached in the internal satocashStatus object.</p>
     *
     * @param sendEncrypted whether to send the command over the secure channel (default: true)
     * @throws Exception if communication fails or status retrieval fails
     * @see SatocashStatus
     */
    public SatocashStatus satocashGetStatus(boolean sendEncrypted) throws Exception {
        logger.fine("SATOCHIPLIB: satocashGetStatus");

        APDUCommand capdu = new APDUCommand((byte) 0xB0, Constants.satocashGetStatus, (byte) 0x00, (byte) 0x00, new byte[0]);
        APDUResponse rapdu = this.cardTransmit(capdu);
        logger.fine("SATOCHIPLIB: R-APDU satocashGetStatus: " + describe(rapdu));
        rapdu.checkOK();

        return new SatocashStatus(rapdu);
    }

    /**
     * Imports a mint URL into the Satocash applet.
     *
     * <p>This method stores a mint URL on the card for use in Cashu token operations.
     * The mint URL is used to identify which mint server to interact with for token
     * minting and spending operations.</p>
     *
     * @param mintUrl the mint URL to import (UTF-8 encoded string)
     * @return the assigned mint index
     * @throws Exception if the import fails or URL is invalid
     */
    public byte satocashImportMint(String mintUrl) throws Exception {
        logger.fine("SATOCHIPLIB: satocashImportMint");

        byte cla = (byte) 0xB0;
        byte ins = Constants.satocashImportMint;
        byte p1 = (byte) 0x00;
        byte p2 = (byte) 0x00;

        byte[] mintUrlBytes = mintUrl.getBytes(StandardCharsets.UTF_8);
        byte[] data = new byte[1 + mintUrlBytes.length];
        data[0] = (byte) mintUrlBytes.length;
        System.arraycopy(mintUrlBytes, 0, data, 1, mintUrlBytes.length);

        APDUCommand capdu = new APDUCommand(cla, ins, p1, p2, data);
        APDUResponse rapdu = this.cardTransmit(capdu);
        rapdu.checkOK();

        // parse response
        byte[] response = rapdu.getData();
        return response[0];
    }

    /**
     * Exports a mint URL from the Satocash applet.
     *
     * @param index the index of the mint to export
     * @return the mint URL
     * @throws Exception if the export fails or index is invalid
     */
    public String satocashExportMint(byte index) throws Exception {
        logger.fine("SATOCHIPLIB: satocashExportMint");

        byte cla = (byte) 0xB0;
        byte ins = Constants.satocashExportMint;
        byte p1 = index;
        byte p2 = (byte) 0x00;

        APDUCommand capdu = new APDUCommand(cla, ins, p1, p2, new byte[0]);
        APDUResponse rapdu = this.cardTransmit(capdu);
        rapdu.checkOK();

        // parse response
        byte[] data = rapdu.getData();
        int urlSize = data[0] & 0xFF;
        byte[] urlBytes = new byte[urlSize];
        System.arraycopy(data, 1, urlBytes, 0, urlSize);

        try {
            return new String(urlBytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            // fallback to hex if UTF-8 decode fails
            String urlHex = SatochipParser.toHexString(urlBytes);
            return urlHex;
        }
    }

    /**
     * Removes a mint from the Satocash applet.
     *
     * @param index the index of the mint to remove
     * @throws Exception if the removal fails
     */
    public void satocashRemoveMint(byte index) throws Exception {
        logger.fine("SATOCHIPLIB: satocashRemoveMint");

        byte cla = (byte) 0xB0;
        byte ins = (byte) Constants.satocashRemoveMint;
        byte p1 = index;
        byte p2 = (byte) 0x00;

        APDUCommand capdu = new APDUCommand(cla, ins, p1, p2, new byte[0]);
        APDUResponse rapdu = this.cardTransmit(capdu);
        rapdu.checkOK();
    }

    /**
     * Imports a keyset into the Satocash applet.
     *
     * @param keysetIdBytes the 8-byte keyset ID
     * @param mintIndex the index of the associated mint
     * @param unit the unit type for this keyset
     * @return the assigned keyset index
     * @throws Exception if the import fails
     */
    public byte satocashImportKeyset(byte[] keysetIdBytes, byte mintIndex, byte unit) throws Exception {
        logger.fine("SATOCHIPLIB: satocashImportKeyset");

        byte cla = (byte) 0xB0;
        byte ins = Constants.satocashImportKeyset;
        byte p1 = (byte) 0x00;
        byte p2 = (byte) 0x00;

        byte[] data = new byte[keysetIdBytes.length + 2];
        System.arraycopy(keysetIdBytes, 0, data, 0, keysetIdBytes.length);
        data[keysetIdBytes.length] = mintIndex;
        data[keysetIdBytes.length + 1] = unit;

        APDUCommand capdu = new APDUCommand(cla, ins, p1, p2, data);
        APDUResponse rapdu = this.cardTransmit(capdu);
        rapdu.checkOK();

        // parse response
        byte[] response = rapdu.getData();
        return response[0];
    }

    /**
     * Exports keysets from the Satocash applet.
     *
     * @param indexes the array of keyset indexes to export
     * @return a map of keyset index to SatocashKeyset
     * @throws Exception if the export fails
     */
    public Map<Byte, SatocashKeyset> satocashExportKeysets(byte[] indexes) throws Exception {
        logger.fine("SATOCHIPLIB: satocashExportKeysets");

        byte cla = (byte) 0xB0;
        byte ins = Constants.satocashExportKeyset;
        byte p1 = (byte) 0x00;
        byte p2 = (byte) 0x00;

        byte[] data = new byte[1 + indexes.length];
        data[0] = (byte) indexes.length;
        System.arraycopy(indexes, 0, data, 1, indexes.length);

        APDUCommand capdu = new APDUCommand(cla, ins, p1, p2, data);
        APDUResponse rapdu = this.cardTransmit(capdu);
        rapdu.checkOK();

        // parse response
        byte[] response = rapdu.getData();
        if (response.length != indexes.length * 11) {
            throw new RuntimeException("Wrong export keysets size: " + response.length +
                    ", expected: " + (indexes.length * 11));
        }

        Map<Byte, SatocashKeyset> keysetMap = new HashMap<>();
        for (int i = 0; i < indexes.length; i++) {
            int pos = 11 * i;
            byte[] keysetBytes = new byte[11];
            System.arraycopy(response, pos, keysetBytes, 0, 11);
            SatocashKeyset keyset = new SatocashKeyset(keysetBytes);
            keysetMap.put(keyset.getIndex(), keyset);
        }

        return keysetMap;
    }

    /**
     * Removes a keyset from the Satocash applet.
     *
     * @param index the index of the keyset to remove
     * @throws Exception if the removal fails
     */
    public void satocashRemoveKeyset(byte index) throws Exception {
        logger.fine("SATOCHIPLIB: satocashRemoveKeyset");

        byte cla = (byte) 0xB0;
        byte ins = Constants.satocashRemoveKeyset;
        byte p1 = index;
        byte p2 = (byte) 0x00;

        APDUCommand capdu = new APDUCommand(cla, ins, p1, p2, new byte[0]);
        APDUResponse rapdu = this.cardTransmit(capdu);
        rapdu.checkOK();
    }

    /**
     * Imports a proof into the Satocash applet.
     *
     * @param keysetIndex the index of the keyset to use
     * @param amountExponent the amount exponent
     * @param secretBytes the 32-byte secret
     * @param unblindedKeyBytes the 33-byte unblinded key
     * @return the assigned proof index (as 16-bit integer)
     * @throws Exception if the import fails
     */
    public int satocashImportProof(byte keysetIndex, byte amountExponent,
                                   byte[] secretBytes, byte[] unblindedKeyBytes) throws Exception {
        logger.fine("SATOCHIPLIB: satocashImportProof");

        byte cla = (byte) 0xB0;
        byte ins = Constants.satocashImportProof;
        byte p1 = (byte) 0x00;
        byte p2 = (byte) 0x00;

        // data: [keyset_index(1b) | amount_exponent(1b) | unblinded_key(33b) | secret(32b)]
        byte[] data = new byte[2 + unblindedKeyBytes.length + secretBytes.length];
        data[0] = keysetIndex;
        data[1] = amountExponent;
        System.arraycopy(unblindedKeyBytes, 0, data, 2, unblindedKeyBytes.length);
        System.arraycopy(secretBytes, 0, data, 2 + unblindedKeyBytes.length, secretBytes.length);

        APDUCommand capdu = new APDUCommand(cla, ins, p1, p2, data);
        APDUResponse rapdu = this.cardTransmit(capdu);
        rapdu.checkOK();

        // parse response
        byte[] response = rapdu.getData();
        return ((response[0] & 0xFF) << 8) + (response[1] & 0xFF);
    }

    /**
     * Exports proofs from the Satocash applet.
     *
     * @param indexes the array of proof indexes to export
     * @return a map of proof index to SatocashProof
     * @throws Exception if the export fails
     */
    public Map<Integer, SatocashProof> satocashExportProofs(int[] indexes) throws Exception {
        logger.fine("SATOCHIPLIB: satocashExportProofs");

        byte cla = (byte) 0xB0;
        byte ins = Constants.satocashExportProofs;
        byte p1 = (byte) 0x00;

        // OP_INIT
        byte p2 = (byte) 0x01;

        // data (OP_INIT): [ proof_index_list_size(1b) | proof_index(2b) ... | 2FA_size(1b) | 2FA ]
        byte[] data = new byte[1 + indexes.length * 2 + 1]; // +1 for 2FA_size of 0
        data[0] = (byte) indexes.length;
        for (int i = 0; i < indexes.length; i++) {
            data[1 + i * 2] = (byte) (indexes[i] >> 8);
            data[1 + i * 2 + 1] = (byte) (indexes[i] & 0xFF);
        }
        data[data.length - 1] = 0; // 2FA_size = 0

        int proofCounter = 0;
        APDUCommand capdu = new APDUCommand(cla, ins, p1, p2, data);

        APDUResponse rapdu = this.cardTransmit(capdu);
        rapdu.checkOK();

        // parse into proofs
        Map<Integer, SatocashProof> proofMap = new HashMap<>();
        byte[] response = rapdu.getData();
        int pos = 0;
        while (pos < response.length) {
            if (pos + 70 <= response.length) {
                byte[] proofBytes = new byte[70];
                System.arraycopy(response, pos, proofBytes, 0, 70);
                try {
                    SatocashProof proof = new SatocashProof(proofBytes);
                    proofMap.put(proof.getIndex(), proof);
                    proofCounter++;
                } catch (Exception e) {
                    logger.warning("SATOCHIPLIB: satocashExportProofs: failed to parse proof at position " + pos + ": " + e.getMessage());
                }
            }
            pos += 70;
        }

        // OP_PROCESS
        p2 = (byte) 0x02;

        while (true) {
            // check if all proofs have been recovered
            if (proofCounter == indexes.length) {
                return proofMap;
            }

            capdu = new APDUCommand(cla, ins, p1, p2, new byte[0]);
            rapdu = this.cardTransmit(capdu);
            rapdu.checkOK();

            pos = 0;
            response = rapdu.getData();
            while (pos < response.length) {
                if (pos + 70 <= response.length) {
                    byte[] proofBytes = new byte[70];
                    System.arraycopy(response, pos, proofBytes, 0, 70);
                    try {
                        SatocashProof proof = new SatocashProof(proofBytes);
                        proofMap.put(proof.getIndex(), proof);
                        proofCounter++;
                    } catch (Exception e) {
                        logger.warning("SATOCHIPLIB: satocashExportProofs: failed to parse proof at position " + pos + ": " + e.getMessage());
                    }
                }
                pos += 70;
            }
        }
    }

    /**
     * Gets proof information from the Satocash applet.
     *
     * @param unit the unit type to query
     * @param infoType the type of information to retrieve
     * @param indexStart the starting index for the query
     * @param indexSize the number of items to query
     * @return the raw proof information data
     * @throws Exception if the query fails
     */
    public byte[] satocashGetProofInfo(byte unit, byte infoType, int indexStart, int indexSize) throws Exception {
        logger.fine("SATOCHIPLIB: satocashGetProofInfo");

        byte cla = (byte) 0xB0;
        byte ins = Constants.satocashGetProofInfo;
        byte p1 = unit;
        byte p2 = infoType;

        byte[] data = new byte[4];
        data[0] = (byte) (indexStart >> 8);
        data[1] = (byte) (indexStart & 0xFF);
        data[2] = (byte) (indexSize >> 8);
        data[3] = (byte) (indexSize & 0xFF);

        APDUCommand capdu = new APDUCommand(cla, ins, p1, p2, data);

        APDUResponse rapdu = this.cardTransmit(capdu);
        rapdu.checkOK();

        return rapdu.getData();
    }

    /****************************************
     *            PKI commands              *
     ****************************************/

    /**
     * Exports the device's personalization public key.
     *
     * <p>This method retrieves the public key used for device personalization and
     * PKI operations. This key is typically used for:</p>
     * <ul>
     *   <li>Device authentication and identity verification</li>
     *   <li>Certificate chain validation</li>
     *   <li>Secure communication with personalization systems</li>
     *   <li>Challenge-response authentication protocols</li>
     * </ul>
     *
     * <p>The public key is usually set during device manufacturing and cannot
     * be changed by end users.</p>
     *
     * <p><strong>Compatibility:</strong></p>
     * <ul>
     *   <li>Satochip version v0.12-0.5 and higher</li>
     *   <li>All Satodime versions</li>
     *   <li>All Seedkeeper versions</li>
     * </ul>
     *
     * @return the APDU response containing the personalization public key
     * @see #cardExportPersoCertificate()
     * @see #cardChallengeResponsePerso(byte[])
     */
    public APDUResponse cardExportPersoPubkey(){

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_EXPORT_PKI_PUBKEY, 0x00, 0x00, new byte[0]);
        logger.fine("SATOCHIPLIB: C-APDU cardExportPersoPubkey: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardExportPersoPubkey: " + describe(respApdu));

        return respApdu;
    }

    /**
     * Exports the device's personalization certificate in PEM format.
     *
     * <p>This method retrieves the X.509 certificate associated with the device's
     * personalization key. The certificate is transmitted in chunks due to APDU
     * size limitations and assembled into a complete PEM-formatted certificate.</p>
     *
     * <p>The certificate contains:</p>
     * <ul>
     *   <li>Device public key</li>
     *   <li>Certificate authority signatures</li>
     *   <li>Device identification information</li>
     *   <li>Validity periods and usage constraints</li>
     * </ul>
     *
     * <p>This certificate can be used to verify device authenticity and establish
     * trust in the device's cryptographic operations.</p>
     *
     * <p><strong>Compatibility:</strong></p>
     * <ul>
     *   <li>Satochip version v0.12-0.5 and higher</li>
     *   <li>All Satodime versions</li>
     *   <li>All Seedkeeper versions</li>
     * </ul>
     *
     * @return the complete certificate in PEM format, or error message if failed
     * @throws APDUException if certificate retrieval fails
     * @see #cardExportPersoPubkey()
     * @see #cardVerifyAuthenticity()
     */
    public String cardExportPersoCertificate() throws APDUException {

        // init
        byte p1 = 0x00;
        byte p2 = 0x01; // init
        APDUCommand plainApdu = new APDUCommand(0xB0, INS_EXPORT_PKI_CERTIFICATE, p1, p2, new byte[0]);
        logger.fine("SATOCHIPLIB: C-APDU cardExportPersoCertificate - init: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardExportPersoCertificate - init: " + describe(respApdu));
        respApdu.checkOK();
        int sw = respApdu.getSw();
        byte[] response = null;
        int certificate_size = 0;
        if (sw == 0x9000){
            response= respApdu.getData();
            certificate_size= (response[0] & 0xFF) * 256 + (response[1] & 0xFF);
            logger.fine("SATOCHIPLIB: personalization certificate export: certificate size: " + certificate_size);
        } else if (sw == 0x6D00){
            logger.warning("SATOCHIPLIB: Error during personalization certificate export: command unsupported(0x6D00)");
            return "Error during personalization certificate export: command unsupported(0x6D00)";
        } else if (sw == 0x0000){
            logger.warning("SATOCHIPLIB: Error during personalization certificate export: no card present(0x0000)");
            return "Error during personalization certificate export: no card present(0x0000)";
        }

        if (certificate_size==0){
            return ""; //new byte[0]; //"(empty)";
        }

        // UPDATE apdu: certificate data in chunks
        p2= 0x02; //update
        byte[] certificate = new byte[certificate_size];//certificate_size*[0]
        short chunk_size = 128;
        byte[] chunk = new byte[chunk_size];
        int remaining_size = certificate_size;
        int cert_offset = 0;
        byte[] data = new byte[4];
        while(remaining_size > 128){
            // data=[ chunk_offset(2b) | chunk_size(2b) ]
            data[0]= (byte) ((cert_offset>>8)&0xFF);
            data[1]= (byte) (cert_offset&0xFF);
            data[2]= (byte) ((chunk_size>>8)&0xFF);;
            data[3]= (byte) (chunk_size & 0xFF);
            plainApdu = new APDUCommand(0xB0, INS_EXPORT_PKI_CERTIFICATE, p1, p2, data);
            logger.fine("SATOCHIPLIB: C-APDU cardExportPersoCertificate - update: " + describe(plainApdu));
            respApdu = this.cardTransmit(plainApdu);
            logger.fine("SATOCHIPLIB: R-APDU cardExportPersoCertificate - update: " + describe(respApdu));
            respApdu.checkOK();
            // update certificate
            response= respApdu.getData();
            System.arraycopy(response, 0, certificate, cert_offset, chunk_size);
            remaining_size-=chunk_size;
            cert_offset+=chunk_size;
        }

        // last chunk
        data[0]= (byte) ((cert_offset>>8)&0xFF);
        data[1]= (byte) (cert_offset&0xFF);
        data[2]= (byte) ((remaining_size>>8)&0xFF);;
        data[3]= (byte) (remaining_size & 0xFF);
        plainApdu = new APDUCommand(0xB0, INS_EXPORT_PKI_CERTIFICATE, p1, p2, data);
        logger.fine("SATOCHIPLIB: C-APDU cardExportPersoCertificate - final: " + describe(plainApdu));
        respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardExportPersoCertificate - final: " + describe(respApdu));
        respApdu.checkOK();
        // update certificate
        response= respApdu.getData();
        System.arraycopy(response, 0, certificate, cert_offset, remaining_size);
        cert_offset+=remaining_size;

        // parse and return raw certificate
        String cert_pem= parser.convertBytesToStringPem(certificate);

        return cert_pem;
    }

    /**
     * Performs a challenge-response authentication with the card's personalization key.
     *
     * <p>This method executes a cryptographic challenge-response protocol to verify that the
     * card possesses the private key corresponding to its personalization certificate. The
     * challenge is signed by the card using its private key, and the signature can be verified
     * using the card's public key.</p>
     *
     * <p>This operation is typically used as part of the card authentication process to ensure
     * the card is genuine and hasn't been cloned or tampered with.</p>
     *
     * <p><strong>Compatibility:</strong></p>
     * <ul>
     *   <li>Satochip version v0.12-0.5 and higher</li>
     *   <li>All Satodime versions</li>
     *   <li>All Seedkeeper versions</li>
     * </ul>
     *
     * @param challenge_from_host a byte array containing the challenge data to be signed by the card.
     *                           Typically 32 bytes of random data generated by the host
     * @return an {@link APDUResponse} containing the card's challenge response and signature
     *         in the response data field
     * @see APDUResponse
     * @see #cardVerifyAuthenticity()
     */
    public APDUResponse cardChallengeResponsePerso(byte[] challenge_from_host){

        APDUCommand plainApdu = new APDUCommand(0xB0, INS_CHALLENGE_RESPONSE_PKI, 0x00, 0x00, challenge_from_host);
        logger.fine("SATOCHIPLIB: C-APDU cardChallengeResponsePerso: " + describe(plainApdu));
        APDUResponse respApdu = this.cardTransmit(plainApdu);
        logger.fine("SATOCHIPLIB: R-APDU cardChallengeResponsePerso: " + describe(respApdu));

        return respApdu;
    }

    /**
     * Performs complete authenticity verification of the card.
     *
     * <p>This method executes a comprehensive authentication process to verify that the card
     * is genuine and has not been tampered with. The verification process includes:</p>
     * <ul>
     *   <li>Retrieving the card's personalization certificate</li>
     *   <li>Validating the certificate chain against trusted root certificates</li>
     *   <li>Performing challenge-response authentication to verify key possession</li>
     *   <li>Ensuring the certificate matches the card's actual cryptographic capabilities</li>
     * </ul>
     *
     * <p>The method uses embedded certificate authority certificates to validate the full
     * certificate chain, ensuring the card was properly personalized by an authorized entity.</p>
     *
     * <p>The chain is checked by verifying the signature on each of its two links directly with
     * BouncyCastle, rather than through {@code CertPathValidator}: the certificates use the
     * secp256k1 curve, which the JVM-wide {@code jdk.certpath.disabledAlgorithms} policy rejects on
     * some JDK releases regardless of the configured provider. Only the signatures are verified -
     * certificate validity periods and issuer name chaining are not enforced - so an expired device
     * certificate is accepted. The root CA and sub-CA are pinned resources shipped with this
     * library, so the keys used for verification are fixed and not resolved from a trust store.</p>
     *
     * <p><strong>Compatibility:</strong></p>
     * <ul>
     *   <li>Satochip version v0.12-0.5 and higher</li>
     *   <li>All Satodime versions</li>
     *   <li>All Seedkeeper versions</li>
     * </ul>
     *
     * @return a {@link String} array containing verification results:
     *         <ul>
     *           <li>Index 0: "OK" if verification succeeds, "FAIL" if it fails</li>
     *           <li>Index 1: Root CA certificate details</li>
     *           <li>Index 2: Sub-CA certificate details</li>
     *           <li>Index 3: Device certificate details</li>
     *           <li>Index 4: Error message (empty if verification succeeds)</li>
     *         </ul>
     * @see #cardExportPersoCertificate()
     * @see #cardChallengeResponsePerso(byte[])
     */
    public String[] cardVerifyAuthenticity(){

        String txt_error="";
        String txt_ca="(empty)";
        String txt_subca="(empty)";
        String txt_device="(empty)";
        final String FAIL= "FAIL";
        final String OK= "OK";

        // get certificate from device
        String cert_pem="";
        try{
            cert_pem = cardExportPersoCertificate();
        } catch (Exception e){
            logger.warning("SATOCHIPLIB: Exception in cardVerifyAuthenticity:"+ e);
            txt_error= "Unable to retrieve device certificate!";
            //String[] out = new String [5];
            //out[0]={"a","b","c","d"};
            String[] out = new String [] {FAIL, txt_ca, txt_subca, txt_device, txt_error};
            return out;
        }

        // verify certificate chain
        PublicKey pubkeyDevice= null;
        try{
            // load certs
            InputStream isCa = this.getClass().getClassLoader().getResourceAsStream("cert/ca.cert");
            InputStream isSubca;
            if (cardType.equals("satochip")) {
                isSubca = this.getClass().getClassLoader().getResourceAsStream("cert/subca-satochip.cert");
            } else if (cardType.equals("seedkeeper")) {
                isSubca = this.getClass().getClassLoader().getResourceAsStream("cert/subca-seedkeeper.cert");
            } else {
                isSubca = this.getClass().getClassLoader().getResourceAsStream("cert/subca-satodime.cert");
            }
            InputStream isDevice = new ByteArrayInputStream(cert_pem.getBytes(StandardCharsets.UTF_8));
            // gen certs
            CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509", BouncyCastle.PROVIDER); // without BC provider, validation fails...
            X509Certificate certCa = (X509Certificate) certificateFactory.generateCertificate(isCa);
            txt_ca= certCa.toString();
            X509Certificate certSubca = (X509Certificate) certificateFactory.generateCertificate(isSubca);
            txt_subca= certSubca.toString();
            X509Certificate certDevice = (X509Certificate) certificateFactory.generateCertificate(isDevice);
            txt_device= certDevice.toString();

            pubkeyDevice= certDevice.getPublicKey();

            // Verify the two chain links directly against BouncyCastle, rather than through
            // CertPathValidator. PKIX applies the JVM-wide jdk.certpath.disabledAlgorithms
            // security property, which lists secp256k1 on current JDK 8 and 11 builds and so
            // rejects this chain before any provider is consulted; a plain signature check is not
            // subject to that policy. The root CA and sub-CA are pinned resources loaded above,
            // so the verifying keys are fixed by construction.
            // Note this checks the signatures only: certificate validity periods and issuer
            // name chaining are deliberately not enforced.
            try {
                verifyCertificateSignature(certSubca, certCa.getPublicKey());
            } catch (Exception e) {
                throw new RuntimeException("sub-CA certificate is not signed by the root CA", e);
            }
            try {
                verifyCertificateSignature(certDevice, certSubca.getPublicKey());
            } catch (Exception e) {
                throw new RuntimeException("device certificate is not signed by the sub-CA", e);
            }
            logger.fine("SATOCHIPLIB: Certificate chain validated!");

        }catch (Exception e){
            logger.log(Level.WARNING, "SATOCHIPLIB: Exception in cardVerifyAuthenticity", e);
            txt_error= "Failed to validate certificate chain! \r\n\r\n" + e.toString();
            String[] out = new String [] {FAIL, txt_ca, txt_subca, txt_device, txt_error};
            return out;
        }

        // perform challenge-response with the card to ensure that the key is correctly loaded in the device
        try{
            SecureRandom random = new SecureRandom();
            byte[] challenge_from_host= new byte[32];
            random.nextBytes(challenge_from_host);
            APDUResponse rapduChalresp= cardChallengeResponsePerso(challenge_from_host);
            byte[][] parsedData= parser.parseVerifyChallengeResponsePerso(rapduChalresp);
            byte[] challenge_from_device= parsedData[0];
            byte[] sig= parsedData[1];

            // build challenge byte[]
            int offset=0;
            String chalHeaderString=  "Challenge:";
            byte[] chalHeaderBytes= chalHeaderString.getBytes(StandardCharsets.UTF_8);
            byte[] chalFullBytes= new byte[chalHeaderBytes.length + 32 + 32];
            System.arraycopy(chalHeaderBytes, 0, chalFullBytes, offset, chalHeaderBytes.length);
            offset+= chalHeaderBytes.length;
            System.arraycopy(challenge_from_device, 0, chalFullBytes, offset, 32);
            offset+= 32;
            System.arraycopy(challenge_from_host, 0, chalFullBytes, offset, 32);

            // verify sig with pubkeyDevice
            byte[] pubkey= new byte[65];
            byte[] pubkeyEncoded= pubkeyDevice.getEncoded();
            System.arraycopy(pubkeyEncoded, (pubkeyEncoded.length-65), pubkey, 0, 65); // extract pubkey from ASN1 encoding
            boolean isChalrespOk= parser.verifySig(chalFullBytes, sig, pubkey);
            if (!isChalrespOk){
                throw new RuntimeException("Failed to verify challenge-response signature!");
            }
            // TODO: pubkeyDevice should be equal to authentikey
        }catch (Exception e){
            logger.log(Level.WARNING, "SATOCHIPLIB: Exception in cardVerifyAuthenticity", e);
            txt_error= "Failed to verify challenge-response! \r\n\r\n" + e.toString();
            String[] out = new String [] {FAIL, txt_ca, txt_subca, txt_device, txt_error};
            return out;
        }

        String[] out =  new String [] {OK, txt_ca, txt_subca, txt_device, txt_error};
        return out;
    }

    /**
     * Checks that a certificate is signed by the given issuer key, using {@link BouncyCastle#PROVIDER}.
     *
     * <p>Equivalent to {@code cert.verify(issuerKey, provider)}, which only exists from Android
     * API 24, so the signature is checked directly over the TBS part of the certificate.</p>
     *
     * @throws java.security.GeneralSecurityException if the signature does not verify
     */
    private static void verifyCertificateSignature(X509Certificate cert, PublicKey issuerKey)
            throws java.security.GeneralSecurityException {
        java.security.Signature verifier =
                java.security.Signature.getInstance(cert.getSigAlgName(), BouncyCastle.PROVIDER);
        verifier.initVerify(issuerKey);
        verifier.update(cert.getTBSCertificate());
        if (!verifier.verify(cert.getSignature())) {
            throw new java.security.SignatureException("certificate signature does not verify");
        }
    }
}
