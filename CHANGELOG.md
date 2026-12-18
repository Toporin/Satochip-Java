# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This file covers the whole repository. Entries before 0.3.4 describe `satochip-lib` only, which is
where this changelog previously lived.

## [0.3.8]:

New Seedkeeper secret formats (Seedkeeper-agent, Satochip-Utils, pysatochip 0.18.10).

* **Raw label bytes in `SeedkeeperSecretHeader`.** New field `labelBytes` holds the label as stored on
  the card, and `getHeaderBytes()` now uses it. Some labels are binary (credit card, identity,
  password with metadata) and were corrupted by the String round trip, which also broke the encrypted
  import of such secrets during a backup. `label` is now for display only. A new constructor takes the
  label as `byte[]`. The label size byte is read unsigned, and constructors reject labels over 127 bytes.
* **Password label with metadata.** `SeedkeeperPasswordLabel` encodes and decodes the label of a
  Password secret with subtype `SUBTYPE_LABEL_WITH_META` (0x01):
  `[descriptor_size | descriptor | login_size | login | url_size | url]`. For such headers, `label` is
  the non-empty fields joined with `|`, as in pysatochip.
* **New secret types** `SeedkeeperSecretType.CREDIT_CARD` (0xC2) and `IDENTITY` (0xC3).
* **Master password derivation.** `seedkeeperDeriveMasterPassword(sid, salt)` (INS 0xAF) returns the
  64 bytes of `HMAC-SHA512(salt, master_password)` computed by the card, after checking their
  signature against the authentikey.
* Unit tests for `satochip-lib` (JUnit 4): `./gradlew :satochip-lib:test`.

## [0.3.7]:

Changes for the Nunchuk integration (PR #6).

* **Taproot requires applet protocol 0.16.** Applets up to v0.15-0.1 computed the TapTweak tagged
  hash over `x(P) XOR h` instead of the BIP341 `x(P) || h` (fixed in the Satochip applet v0.16).
  Taproot was never in production on those versions, so `cardTaprootTweakPrivateKey()` now throws
  `UnsupportedOperationException` when tweaking is requested on an older card. Bypassing the tweak
  (e.g. for Nostr) still works on any version. A null or empty tweak means no script tree (BIP86);
  a 32-byte all-zero tweak is treated as a merkle root and gives a different key.
* **Taproot capabilities in the card status.** `ApplicationStatus.supportsTaproot()` (protocol 0.16+
  with the Schnorr feature enabled) and `supportsTaprootMultisig()` (the MuSig2 feature also enabled).
* **2FA status.** `ApplicationStatus.needs2FA()` is added. The 2FA flag is no longer reset to false
  when the status does not report the secure channel byte.
* **Response checks (API change).** `cardBip32ImportSeed()` and `cardSignTransactionHash()` now call
  `checkOK()` and declare `throws APDUException`, so callers must handle it. `cardBip32ImportSeed()`
  rejects seeds outside 16-64 bytes, and `cardSignTransactionHash()` throws
  `IllegalArgumentException` instead of `RuntimeException` for wrong input lengths.
* **MuSig2 fix.** `cardMusig2GenerateNonce()` encoded the length of `aggpk` instead of `extra` for
  the extra input.

## [0.3.6]:

Logging and dependency hygiene, following a security review of the Seedkeeper Android app.

* **No secrets or personal data in logs.** APDUs used to be logged in hex, some at WARNING level,
  which reaches logcat in every build: the first command of a SeedKeeper import carries the secret
  label, and at INFO decrypted secret exports, BIP85 entropy, card labels and xpubs were logged too.
  Commands and responses are now only described by header, lengths and status word, whatever the
  level. Routine messages are logged at `FINE`, so nothing reaches the default `INFO` output;
  `WARNING` is kept for real failures. `System.out` and `printStackTrace()` are gone from
  `satochip-lib`.
* **The logger level belongs to the application.** The `SatochipCommandSet` constructor no longer
  resets the shared `org.satochip.client` logger to `WARNING`. `setLoggerLevel(String)` accepts any
  `java.util.logging` level name, case-insensitively, plus `"debug"` (`FINE`).
* **No global "BC" provider needed.** The library passes its own `BouncyCastleProvider` instance
  (`org.satochip.client.BouncyCastle.PROVIDER`) to every JCA call, so it works on Android and desktop
  without setup. `PCSCCardChannel` and `NFCCardManager` no longer call
  `Crypto.addBouncyCastleProvider()`, which on Android replaced the platform's "BC" provider for the
  whole app; the method is kept but deprecated. Apps that look up "BC" by name in their own code
  must now register it themselves.
* **BitcoinJ dropped.** `satochip-lib` only used its `Sha256Hash` and `Base58`, now replaced by
  `org.satochip.client.Sha256` and `org.satochip.client.Base58`. Apps that use BitcoinJ must declare
  it themselves.
* **BouncyCastle: `bcprov-jdk15to18:1.86`** instead of `bcprov-jdk18on:1.78`. This is the artifact
  BitcoinJ uses, so Gradle keeps a single copy, the newest, with no exclusions. Builds that also get
  `bcprov-jdk18on` from another dependency still need to exclude one of the two.
* **`SW_LOCK_ERROR` (0x9C30).** `Constants.SW_LOCK_ERROR`, `SW_EXPORT_NOT_ALLOWED`,
  `SW_USAGE_NOT_ALLOWED` and `SW_WRONG_SECRET_TYPE` were declared as `byte` and truncated (e.g. to
  0x30); they are now `int` with their full value. `APDUResponse.SW_LOCK_ERROR` is added, and the
  `check*()` methods throw the new `LockErrorException` (a subclass of `APDUException`, `sw` unchanged)
  for this status word.
* **`NFCCardManager` without polling thread.** The card session now runs from `onTagDiscovered()`:
  connect, `CardListener.onConnected()`, close, `onDisconnected()`. This removes the endless loop and
  the "Tag is out of date" stack traces printed on every disconnect. The channel is only valid during
  `onConnected()`. The class still extends `Thread` so that `start()` keeps compiling, as a no-op.
* **`satochip-android` logs through `java.util.logging`** (logger `org.satochip.android`) instead of
  `android.util.Log`, whose `Log.d` calls always reached logcat, whatever the app's settings.
  `NFCCardChannel` no longer logs each APDU: with the secure channel it only saw the encrypted
  envelope, and `SatochipCommandSet` already logs the plain command header.
* **`satochip-android` on JitPack**, as `com.github.Toporin.Satochip-Java:satochip-android:<tag>`
  (AAR with sources).

## [0.3.5]:

Add `cardResetFactoryV3()`: factory reset for Satochip v0.16 and higher, which replaces the legacy
multi-command reset with a single command (ins 0xFD, p1 0xAA, p2 0x55) sent through the secure
channel. The reset requires neither the PIN nor a blocked PUK, so it also works on a card whose PIN
is forgotten.

The card type and the protocol version are checked first: the method throws
`UnsupportedOperationException` on a non-Satochip card or an applet older than v0.16, and an
`APDUException` if the card is not set up. On success the secure channel, the cached status and the
cached PIN are reset, as the card is back to its fresh-install state.

The legacy `cardSendResetCommand()` (Satochip below v0.16, SeedKeeper) is unchanged.

## [0.3.4]:

Java 17 support. The build now runs on JDK 17 (Gradle 4.10.2 -> 8.10, Android Gradle Plugin
3.2.1 -> 8.5.2), while the published bytecode stays at Java 11, so existing consumers are
unaffected. One behavioural fix was required, listed first because it affects card verification at
runtime.

* Fix `cardVerifyAuthenticity()`, which was broken on every current JDK. The bundled sub-CA
  certificates use secp256k1, and the old `CertPathValidator` (PKIX) path failed two different
  ways: on JDK 8 and 11 the JVM-wide `jdk.certpath.disabledAlgorithms` property lists that curve
  (via `include jdk.disabled.namedCurves`) and rejected the chain before any provider was
  consulted, while on JDK 16+ the property ships empty but `SunEC` had dropped the curve outright.
  The chain is now verified by checking its two links directly with `Certificate.verify(key, "BC")`,
  which is not subject to the certpath policy and goes straight to BouncyCastle. Verified on JDK 8,
  11, 17 and 21, all of which now validate with no JVM configuration; wrong-key chains are still
  rejected. `CertPathValidator`, `PKIXParameters` and the in-memory `KeyStore` trust anchor are
  gone, along with the `setSigProvider` workaround.
  This narrows the check deliberately: only the signatures are verified, so certificate validity
  periods and issuer name chaining are no longer enforced. The root CA and sub-CA are pinned
  resources loaded from the jar rather than trust-store lookups, so the verifying keys are fixed by
  construction and name chaining prevented nothing; the practical change is that an expired device
  certificate now passes. The challenge-response step that follows is unchanged.
* Pin the compiled bytecode level. `satochip-lib` and `satochip-desktop` previously set no
  `targetCompatibility` at all, so the published class-file version silently followed whichever JDK
  built them. Both now compile with `options.release = 11` regardless of the build JDK, and the
  build itself requires JDK 17.
* Expose BouncyCastle as an `api` dependency. `SatochipParser.Recover()` returns
  `org.bouncycastle.math.ec.ECPoint`, but BouncyCastle was an `implementation` dependency and so
  landed in `runtime` scope in the published POM, meaning external callers of `Recover()` could not
  compile against it without declaring BouncyCastle themselves.
* Upgrade BouncyCastle to `bcprov-jdk18on:1.78`, replacing the 2018-era `bcprov-jdk15on:1.60`, and
  exclude the `bcprov-jdk15to18:1.69` copy that arrived transitively through bitcoinj. The two
  artifact IDs cannot be deduplicated by Gradle, so both sets of `org.bouncycastle` packages were
  previously on the classpath at once.
* Unify the version and group across all three modules. `satochip-android` previously pinned its
  own `version='0.0.2'` and `group='org.satochip'`, so it now tracks the repository version and
  sits under `com.github.Toporin.Satochip-Java` with its siblings. The module is not published, so
  no released coordinates change.
* `satochip-android`: `compileSdk` 28 -> 34, and the manifest `package` attribute is replaced by
  the `namespace` DSL, both required by AGP 8. `minSdk` stays at 19.

## [0.3.3]:

Merges the Schnorr/MuSig2 and Satocash support from 0.3.1-0.3.2 with the PIN and
signature-parsing fixes from 0.2.6. No API was removed; the two lines of development touched
different commands.

* Make the Schnorr/Taproot/MuSig2 commands public. `cardTaprootTweakPrivateKey()`,
  `cardMusig2GenerateNonce()` and `cardMusig2Sign()` were declared private in 0.3.2 with no public
  wrapper, so the feature the 0.3.2 notes advertise was unreachable from outside the library: only
  `cardSignSchnorrHash()` was public, and it needs a prior taproot tweak.
* Fix `cardTaprootTweakPrivateKey()` for BIP86 key-path-only spending. It required a 32-byte tweak,
  but Satochip v0.16 expects `tweak_size = 0` when the output commits to no script tree, and the
  two are **not** interchangeable: BIP341 hashes `x(P)` alone in the first case and
  `x(P) || 32 zero bytes` in the second, producing a different output key. A client sending 32 zero
  bytes to mean "no script tree" would therefore derive the wrong address. `tweak` may now be
  `null` (or empty) for `tweak_size = 0`; any length other than 0 or 32 is rejected.
  Verified on a simulated v0.16 card: both forms produce signatures that verify against an
  independent BIP340 verifier, and the two output keys differ as the specification requires.
* `cardUnblockPin()` keeps the applet-aware behaviour introduced in 0.2.6 (see below): Satochip
  v0.16 and later get the length-prefixed payload, everything else keeps the legacy one.
* The DER signature-parsing fix from 0.2.6 also benefits the new Schnorr and MuSig2 commands, which
  parse card signatures through the same code path.

## [0.3.2]:

Add Schnorr signature & Musig2 signature support for Satochip:
* byte[] cardTaprootTweakPrivateKey(int keynbr, byte[] tweak, Boolean bypass_flag)
* byte[] cardSignSchnorrHash(byte[] txhash, byte[] chalresponse)
* byte[][] cardMusig2GenerateNonce(int keynbr, byte[] aggpk, byte[] msg, byte[] extra)
* byte[] cardMusig2Sign(int keynbr, byte[] secnonce, byte[] b, byte[] ea, Boolean r_has_even_y, Boolean ggacc_is_1)

## [0.3.1]:

* Add Satocash support (wip)
## [0.2.6]:

* Fix `cardUnblockPin()` for Satochip applet v0.16: the applet changed the UNBLOCK PIN data format to `[PUK_size(1b) | PUK | (optional) PIN_size(1b) | PIN]`, but the library still sent the bare PUK with no length prefix, so unblocking a v0.16 Satochip always failed. The format is now selected from the applet type and the protocol version reported by GET STATUS (cached after the first select): Satochip v0.16 and later get the length-prefixed payload, while earlier Satochip versions, SeedKeeper and Satodime keep the legacy bare-PUK payload.
* Add `cardUnblockPin(byte[] puk, byte[] newPin)`, which unblocks a PIN and replaces it in one command, as allowed by Satochip v0.16. Passing a new PIN to an applet that does not support it throws `IllegalArgumentException` rather than sending a payload the card would misparse. The existing single-argument `cardUnblockPin(byte[] puk)` is unchanged for callers and keeps the previous PIN.
* Fix an intermittent failure in every command that recovers a public key from a signature, including `cardInitiateSecureChannel()`. `parseToCompactSignature()` accepted a DER INTEGER only at length 0x20 or 0x21 and threw "Wrong signature r/s length" otherwise, but DER is minimally encoded: a value below 2^248 is emitted in fewer than 32 bytes, which happens for about one signature component in 256. Measured against a simulated card, `cardInitiateSecureChannel()` failed roughly 1% of the time before the fix and 0 times in 2000 attempts after it. Integers of any length up to 32 bytes are now right-aligned and zero-padded.
* Fix a potential `NullPointerException` in `recoverPubkey()` and `recoverRecId()`: `Recover()` returns null for a recovery id that yields no point on the curve, and the result was dereferenced without a check. `recoverPossiblePubkeys()` already guarded against this.
* Add `SatochipCommandSet.getCardType()`, returning the applet type selected on the card ("satochip", "seedkeeper", "satodime", "unknown", or null before the first select).
* Fix `ApplicationStatus.getProtocolVersion()` for minor versions of 0x80 or above: the version bytes were sign-extended when packed into an int, which would have made version comparisons negative and therefore wrong. Values below 0x80, which is every released version so far, are unaffected.
* Publish `satochip-lib` and `satochip-desktop` to JitPack. Previously neither module declared a group or a version, so JitPack published only a 3 KB `satochip-desktop` jar containing `PCSCCardChannel`, and `SatochipCommandSet` was not available to consumers at all. Also replace `jcenter()`, sunset in 2021, with `mavenCentral()`.

## [0.2.5]:

Support for Satodime v0.2:
* Add SatodimeStatus fixedCvc & isCoa fields and getter

## [0.2.4]:

* Improve javadoc, minor code refactor.

## [0.2.3]:

* Return default values instead of throwing for unsupported values in SeedkeeperExportRights, SeedkeeperSecretOrigin, SeedkeeperSecretType

## [0.2.2]:

* Add Exception related to PIN mgmt in cardVerifyPin, cardChangePin & cardUnblockPin 
* Note: this release breaks changeCardPin() compatibility.

## [0.2.1]:

* Application status: add getCardVersionString() function
* patch: remove sensitive info from logs

## [0.2.0]:

* feature: card get label, change pin and update card label implemented
* recover list of authentikeys from cardInitiateSecureChannel()

## [0.1.0]:

* Add Seedkeeper support

## [0.0.4]:

* Add logging support.
Using setLoggerLevel() method of SatochipCommandSet class, the level of logging can be defined.

## [0.0.3]:

* patch minor issue: only increase unlock_counter if sensitive APDU succeeds