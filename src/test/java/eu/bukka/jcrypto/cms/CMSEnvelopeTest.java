package eu.bukka.jcrypto.cms;

import eu.bukka.jcrypto.options.CMSEnvelopeOptions;
import eu.bukka.jcrypto.test.CommonTest;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthEnvelopedData;
import org.bouncycastle.cms.CMSAuthenticatedData;
import org.bouncycastle.cms.CMSAuthenticatedDataGenerator;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.KEKRecipientId;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.SimpleAttributeTableGenerator;
import org.bouncycastle.cms.jcajce.JceCMSMacCalculatorBuilder;
import org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator;
import org.bouncycastle.crypto.agreement.DHStandardGroups;
import org.bouncycastle.crypto.params.DHParameters;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemWriter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.FileWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Map;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CMSEnvelopeTest extends CommonTest {
    private static final byte[] CONTENT = "Some CMS content to envelope and recover.".getBytes();
    private static final String SECRET_KEY = "000102030405060708090A0B0C0D0E0F";
    private static final String SECRET_KEY_ID = "C0FEE0";

    @TempDir
    File tempDir;

    private int fileCounter = 0;

    // --- roundtrip helpers ----------------------------------------------------

    private CMSEnvelopeOptions baseOptions(String algorithm) {
        CMSEnvelopeOptions options = mock(CMSEnvelopeOptions.class);
        when(options.getForm()).thenReturn("DER");
        when(options.getAlgorithm()).thenReturn(algorithm);
        return options;
    }

    private byte[] encrypt(CMSEnvelopeOptions options, byte[] content) throws Exception {
        when(options.getInputData()).thenReturn(content);
        ArgumentCaptor<byte[]> encrypted = ArgumentCaptor.forClass(byte[].class);
        new CMSEnvelope(options).encrypt();
        verify(options).writeOutputData(encrypted.capture());
        return encrypted.getValue();
    }

    private byte[] decrypt(CMSEnvelopeOptions options, byte[] encrypted) throws Exception {
        when(options.getInputData()).thenReturn(encrypted);
        ArgumentCaptor<byte[]> decrypted = ArgumentCaptor.forClass(byte[].class);
        new CMSEnvelope(options).decrypt();
        verify(options).writeOutputData(decrypted.capture());
        return decrypted.getValue();
    }

    private void assertRoundTrip(CMSEnvelopeOptions encryptOptions, CMSEnvelopeOptions decryptOptions)
            throws Exception {
        byte[] encrypted = encrypt(encryptOptions, CONTENT);
        byte[] decrypted = decrypt(decryptOptions, encrypted);
        assertArrayEquals(CONTENT, decrypted);
    }

    // --- KEK (shared secret key) ---------------------------------------------

    private CMSEnvelopeOptions kekOptions(String algorithm, String contentType) {
        CMSEnvelopeOptions options = baseOptions(algorithm);
        when(options.getContentType()).thenReturn(contentType);
        when(options.getSecretKey()).thenReturn(SECRET_KEY);
        when(options.getSecretKeyIdentifier()).thenReturn(SECRET_KEY_ID);
        return options;
    }

    @Test
    void kekEnvelopedAes128Cbc() throws Exception {
        assertRoundTrip(kekOptions("aes-128-cbc", null), kekOptions("aes-128-cbc", null));
    }

    @Test
    void kekAuthEnvelopedAes128Gcm() throws Exception {
        assertRoundTrip(kekOptions("aes-128-gcm", null), kekOptions("aes-128-gcm", null));
    }

    @Test
    void kekKeyIdentifierIsHexDecoded() throws Exception {
        // The KEK identifier is stored hex-decoded so it matches OpenSSL's OPENSSL_hexstr2buf.
        byte[] encrypted = encrypt(kekOptions("aes-128-cbc", null), CONTENT);
        RecipientInformation recipient = new CMSEnvelopedData(encrypted)
                .getRecipientInfos().getRecipients().iterator().next();
        KEKRecipientId recipientId = (KEKRecipientId) recipient.getRID();
        assertArrayEquals(Hex.decode(SECRET_KEY_ID), recipientId.getKeyIdentifier());
    }

    @Test
    void kekEnvelopedAes128GcmWithEnvelopedContentType() throws Exception {
        // AEAD cipher forced into a plain enveloped-data structure rather than authEnveloped-data.
        assertRoundTrip(kekOptions("aes-128-gcm", "enveloped-data"),
                kekOptions("aes-128-gcm", "enveloped-data"));
    }

    @Test
    void decryptInPemFormKeepsBinaryContent() throws Exception {
        // PEM only describes the CMS structure; the recovered content must come back byte for byte.
        byte[] content = new byte[256];
        for (int i = 0; i < content.length; i++) {
            content[i] = (byte) i;
        }
        File encryptedFile = new File(tempDir, "enveloped.pem");
        CMSEnvelopeOptions encryptOptions = kekOptions("aes-128-cbc", null);
        when(encryptOptions.getForm()).thenReturn("PEM");
        when(encryptOptions.getOutputFile()).thenReturn(encryptedFile);
        when(encryptOptions.getInputData()).thenReturn(content);
        new CMSEnvelope(encryptOptions).encrypt();

        CMSEnvelopeOptions decryptOptions = kekOptions("aes-128-cbc", null);
        when(decryptOptions.getForm()).thenReturn("PEM");
        assertArrayEquals(content, decrypt(decryptOptions, Files.readAllBytes(encryptedFile.toPath())));
    }

    // --- authEnveloped-data attributes ---------------------------------------

    private static final String AUTH_ATTR_OID = "1.3.6.1.4.1.99999.1";
    private static final String UNAUTH_ATTR_OID = "1.3.6.1.4.1.99999.2";

    private String attributeValue(Attribute attribute) {
        return DERUTF8String.getInstance(attribute.getAttributeValues()[0]).getString();
    }

    @Test
    void authEnvelopedCarriesAuthenticatedAndUnauthenticatedAttributes() throws Exception {
        CMSEnvelopeOptions encryptOptions = kekOptions("aes-128-gcm", null);
        when(encryptOptions.getAuthenticatedAttributes()).thenReturn(Map.of(AUTH_ATTR_OID, "auth-value"));
        when(encryptOptions.getUnauthenticatedAttributes()).thenReturn(Map.of(UNAUTH_ATTR_OID, "unauth-value"));
        byte[] encrypted = encrypt(encryptOptions, CONTENT);

        CMSAuthEnvelopedData authEnvelopedData = new CMSAuthEnvelopedData(encrypted);
        assertEquals("auth-value",
                attributeValue(authEnvelopedData.getAuthAttrs().get(new ASN1ObjectIdentifier(AUTH_ATTR_OID))));
        assertEquals("unauth-value",
                attributeValue(authEnvelopedData.getUnauthAttrs().get(new ASN1ObjectIdentifier(UNAUTH_ATTR_OID))));

        // attributes must not break the content roundtrip
        assertArrayEquals(CONTENT, decrypt(kekOptions("aes-128-gcm", null), encrypted));
    }

    @Test
    void envelopedDataWithAttributesThrows() {
        CMSEnvelopeOptions options = kekOptions("aes-128-cbc", null);
        when(options.getAuthenticatedAttributes()).thenReturn(Map.of(AUTH_ATTR_OID, "auth-value"));
        CMSException exception = assertThrows(CMSException.class, () -> encrypt(options, CONTENT));
        assertEquals("Attributes are only supported for authEnveloped-data and authenticated-data",
                exception.getMessage());
    }

    // --- KeyTrans (RSA certificate) ------------------------------------------

    private CMSEnvelopeOptions keyTransOptions(String algorithm, Identity recipient) {
        CMSEnvelopeOptions options = baseOptions(algorithm);
        when(options.getCertificateFile()).thenReturn(recipient.certFile);
        when(options.getPrivateKeyFile()).thenReturn(recipient.keyFile);
        return options;
    }

    @Test
    void keyTransEnvelopedAes128Cbc() throws Exception {
        Identity recipient = newIdentity("RSA");
        assertRoundTrip(keyTransOptions("aes-128-cbc", recipient),
                keyTransOptions("aes-128-cbc", recipient));
    }

    @Test
    void keyTransAuthEnvelopedAes256Gcm() throws Exception {
        Identity recipient = newIdentity("RSA");
        assertRoundTrip(keyTransOptions("aes-256-gcm", recipient),
                keyTransOptions("aes-256-gcm", recipient));
    }

    // --- KeyAgree (EC certificates) ------------------------------------------

    private CMSEnvelopeOptions keyAgreeEncryptOptions(String algorithm, Identity sender, Identity recipient) {
        CMSEnvelopeOptions options = baseOptions(algorithm);
        when(options.getSenderCertificateFile()).thenReturn(sender.certFile);
        when(options.getPrivateKeyFile()).thenReturn(sender.keyFile);
        when(options.getRecipientCertificateFile()).thenReturn(recipient.certFile);
        return options;
    }

    private CMSEnvelopeOptions keyAgreeDecryptOptions(String algorithm, Identity recipient) {
        CMSEnvelopeOptions options = baseOptions(algorithm);
        when(options.getRecipientCertificateFile()).thenReturn(recipient.certFile);
        when(options.getPrivateKeyFile()).thenReturn(recipient.keyFile);
        return options;
    }

    @Test
    void keyAgreeEnvelopedAes128Cbc() throws Exception {
        Identity sender = newIdentity("EC");
        Identity recipient = newIdentity("EC");
        assertRoundTrip(keyAgreeEncryptOptions("aes-128-cbc", sender, recipient),
                keyAgreeDecryptOptions("aes-128-cbc", recipient));
    }

    @Test
    void keyAgreeAuthEnvelopedAes128Gcm() throws Exception {
        Identity sender = newIdentity("EC");
        Identity recipient = newIdentity("EC");
        assertRoundTrip(keyAgreeEncryptOptions("aes-128-gcm", sender, recipient),
                keyAgreeDecryptOptions("aes-128-gcm", recipient));
    }

    @Test
    void keyAgreeDhEnvelopedAes128Cbc() throws Exception {
        Identity sender = newIdentity("DH");
        Identity recipient = newIdentity("DH");
        byte[] encrypted = encrypt(keyAgreeEncryptOptions("aes-128-cbc", sender, recipient), CONTENT);

        RecipientInformation recipientInformation = new CMSEnvelopedData(encrypted)
                .getRecipientInfos().getRecipients().iterator().next();
        assertEquals(PKCSObjectIdentifiers.id_alg_ESDH.getId(), recipientInformation.getKeyEncryptionAlgOID());
        assertArrayEquals(CONTENT, decrypt(keyAgreeDecryptOptions("aes-128-cbc", recipient), encrypted));
    }

    @Test
    void keyAgreeDhAuthEnvelopedAes128Gcm() throws Exception {
        Identity sender = newIdentity("DH");
        Identity recipient = newIdentity("DH");
        assertRoundTrip(keyAgreeEncryptOptions("aes-128-gcm", sender, recipient),
                keyAgreeDecryptOptions("aes-128-gcm", recipient));
    }

    // --- Password -------------------------------------------------------------

    private static final String PASSWORD = "correct horse battery staple";

    private CMSEnvelopeOptions passwordOptions(String algorithm) {
        CMSEnvelopeOptions options = baseOptions(algorithm);
        when(options.getPassword()).thenReturn(PASSWORD);
        return options;
    }

    /** The cipher that the PWRI-KEK key wrap of a password recipient uses. */
    private ASN1ObjectIdentifier passwordKeyAlgorithm(RecipientInformation recipient) {
        return AlgorithmIdentifier.getInstance(recipient.getKeyEncryptionAlgorithm().getParameters())
                .getAlgorithm();
    }

    @Test
    void passwordEnvelopedAes128Cbc() throws Exception {
        assertRoundTrip(passwordOptions("aes-128-cbc"), passwordOptions("aes-128-cbc"));
    }

    @Test
    void passwordAuthEnvelopedAes256GcmWrapsKeyWithCbc() throws Exception {
        // PWRI-KEK needs a CBC cipher, so a GCM content cipher defaults to CBC with the same key size.
        byte[] encrypted = encrypt(passwordOptions("aes-256-gcm"), CONTENT);
        RecipientInformation recipient = new CMSAuthEnvelopedData(encrypted)
                .getRecipientInfos().getRecipients().iterator().next();
        assertEquals(CMSAlgorithm.AES256_CBC, passwordKeyAlgorithm(recipient));
        assertArrayEquals(CONTENT, decrypt(passwordOptions("aes-256-gcm"), encrypted));
    }

    @Test
    void passwordUsesConfiguredKeyAlgorithm() throws Exception {
        CMSEnvelopeOptions encryptOptions = passwordOptions("aes-128-cbc");
        when(encryptOptions.getKeyAlgorithm()).thenReturn("aes-256-cbc");
        byte[] encrypted = encrypt(encryptOptions, CONTENT);
        RecipientInformation recipient = new CMSEnvelopedData(encrypted)
                .getRecipientInfos().getRecipients().iterator().next();
        assertEquals(CMSAlgorithm.AES256_CBC, passwordKeyAlgorithm(recipient));
        assertArrayEquals(CONTENT, decrypt(passwordOptions("aes-128-cbc"), encrypted));
    }

    @Test
    void passwordWithAeadKeyAlgorithmThrows() {
        CMSEnvelopeOptions options = passwordOptions("aes-128-gcm");
        when(options.getKeyAlgorithm()).thenReturn("aes-128-gcm");
        CMSException exception = assertThrows(CMSException.class, () -> new CMSEnvelope(options).encrypt());
        assertEquals("Password recipient key algorithm must be a CBC cipher: aes-128-gcm",
                exception.getMessage());
    }

    @Test
    void passwordDecryptWithWrongPasswordThrows() throws Exception {
        byte[] encrypted = encrypt(passwordOptions("aes-128-cbc"), CONTENT);
        CMSEnvelopeOptions decryptOptions = baseOptions("aes-128-cbc");
        when(decryptOptions.getPassword()).thenReturn("wrong password");
        when(decryptOptions.getInputData()).thenReturn(encrypted);
        assertThrows(CMSException.class, () -> new CMSEnvelope(decryptOptions).decrypt());
        verify(decryptOptions, never()).writeOutputData(any());
    }

    // --- authenticated-data (MAC only) ---------------------------------------

    private CMSEnvelopeOptions authenticated(CMSEnvelopeOptions options) {
        when(options.getContentType()).thenReturn("authenticated-data");
        return options;
    }

    @Test
    void authenticatedKekHmacSha256() throws Exception {
        assertRoundTrip(authenticated(kekOptions("aes-128-cbc", "authenticated-data")),
                authenticated(kekOptions("aes-128-cbc", "authenticated-data")));
    }

    @Test
    void authenticatedKeyTrans() throws Exception {
        Identity recipient = newIdentity("RSA");
        assertRoundTrip(authenticated(keyTransOptions("aes-128-cbc", recipient)),
                authenticated(keyTransOptions("aes-128-cbc", recipient)));
    }

    @Test
    void authenticatedKeyAgree() throws Exception {
        Identity sender = newIdentity("EC");
        Identity recipient = newIdentity("EC");
        assertRoundTrip(authenticated(keyAgreeEncryptOptions("aes-128-cbc", sender, recipient)),
                authenticated(keyAgreeDecryptOptions("aes-128-cbc", recipient)));
    }

    @Test
    void authenticatedPassword() throws Exception {
        assertRoundTrip(authenticated(passwordOptions("aes-128-cbc")),
                authenticated(passwordOptions("aes-128-cbc")));
    }

    @Test
    void authenticatedUsesConfiguredMacAlgorithm() throws Exception {
        CMSEnvelopeOptions encryptOptions = authenticated(kekOptions("aes-128-cbc", "authenticated-data"));
        when(encryptOptions.getMacAlgorithm()).thenReturn("sha512");
        byte[] encrypted = encrypt(encryptOptions, CONTENT);

        assertEquals(PKCSObjectIdentifiers.id_hmacWithSHA512.getId(),
                new CMSAuthenticatedData(encrypted).getMacAlgOID());
        assertArrayEquals(CONTENT, decrypt(authenticated(kekOptions("aes-128-cbc", "authenticated-data")), encrypted));
    }

    @Test
    void authenticatedCarriesAttributes() throws Exception {
        CMSEnvelopeOptions encryptOptions = authenticated(kekOptions("aes-128-cbc", "authenticated-data"));
        when(encryptOptions.getAuthenticatedAttributes()).thenReturn(Map.of(AUTH_ATTR_OID, "auth-value"));
        when(encryptOptions.getUnauthenticatedAttributes()).thenReturn(Map.of(UNAUTH_ATTR_OID, "unauth-value"));
        byte[] encrypted = encrypt(encryptOptions, CONTENT);

        CMSAuthenticatedData authenticatedData = new CMSAuthenticatedData(encrypted,
                new JcaDigestCalculatorProviderBuilder().setProvider("BC").build());
        assertEquals("auth-value",
                attributeValue(authenticatedData.getAuthAttrs().get(new ASN1ObjectIdentifier(AUTH_ATTR_OID))));
        assertEquals("unauth-value",
                attributeValue(authenticatedData.getUnauthAttrs().get(new ASN1ObjectIdentifier(UNAUTH_ATTR_OID))));
        // The mandatory attributes are kept next to the custom ones.
        assertNotNull(authenticatedData.getAuthAttrs().get(CMSAttributes.contentType));
        assertNotNull(authenticatedData.getAuthAttrs().get(CMSAttributes.messageDigest));

        assertArrayEquals(CONTENT, decrypt(authenticated(kekOptions("aes-128-cbc", "authenticated-data")), encrypted));
    }

    /** Flips a bit in the last byte of the first occurrence of {@code target} in the encoded structure. */
    private byte[] tamper(byte[] encoded, byte[] target) {
        byte[] tampered = encoded.clone();
        for (int offset = 0; offset <= tampered.length - target.length; offset++) {
            if (Arrays.equals(tampered, offset, offset + target.length, target, 0, target.length)) {
                tampered[offset + target.length - 1] ^= 0x01;
                return tampered;
            }
        }
        throw new IllegalArgumentException("Bytes to tamper with not found");
    }

    private void assertAuthenticatedDecryptThrows(byte[] encrypted, String message) throws Exception {
        CMSEnvelopeOptions decryptOptions = authenticated(kekOptions("aes-128-cbc", "authenticated-data"));
        when(decryptOptions.getInputData()).thenReturn(encrypted);
        CMSException exception = assertThrows(CMSException.class,
                () -> new CMSEnvelope(decryptOptions).decrypt());
        assertEquals(message, exception.getMessage());
        verify(decryptOptions, never()).writeOutputData(any());
    }

    @Test
    void authenticatedWithTamperedContentThrows() throws Exception {
        byte[] encrypted = encrypt(authenticated(kekOptions("aes-128-cbc", "authenticated-data")), CONTENT);
        assertAuthenticatedDecryptThrows(tamper(encrypted, CONTENT), "MAC verification failure");
    }

    @Test
    void authenticatedWithTamperedMacThrows() throws Exception {
        byte[] encrypted = encrypt(authenticated(kekOptions("aes-128-cbc", "authenticated-data")), CONTENT);
        byte[] mac = new CMSAuthenticatedData(encrypted).getMac();
        assertAuthenticatedDecryptThrows(tamper(encrypted, mac), "MAC verification failure");
    }

    @Test
    void authenticatedWithAttributesAndTamperedContentThrows() throws Exception {
        // With authenticated attributes the MAC covers the attributes, so tampered content only
        // shows up as a mismatch with their message-digest attribute.
        CMSEnvelopeOptions encryptOptions = authenticated(kekOptions("aes-128-cbc", "authenticated-data"));
        when(encryptOptions.getAuthenticatedAttributes()).thenReturn(Map.of(AUTH_ATTR_OID, "auth-value"));
        byte[] encrypted = encrypt(encryptOptions, CONTENT);
        assertAuthenticatedDecryptThrows(tamper(encrypted, CONTENT), "Content digest verification failure");
    }

    @Test
    void authenticatedWithAttributesWithoutMessageDigestThrows() throws Exception {
        // Attributes without a message-digest leave the content outside of the MAC.
        ASN1EncodableVector attributes = new ASN1EncodableVector();
        attributes.add(new Attribute(new ASN1ObjectIdentifier(AUTH_ATTR_OID),
                new DERSet(new DERUTF8String("auth-value"))));
        CMSAuthenticatedDataGenerator generator = new CMSAuthenticatedDataGenerator();
        generator.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(Hex.decode(SECRET_KEY_ID),
                new SecretKeySpec(Hex.decode(SECRET_KEY), "AES")).setProvider("BC"));
        generator.setAuthenticatedAttributeGenerator(
                new SimpleAttributeTableGenerator(new AttributeTable(attributes)));
        byte[] encrypted = generator.generate(new CMSProcessableByteArray(CONTENT),
                new JceCMSMacCalculatorBuilder(PKCSObjectIdentifiers.id_hmacWithSHA256).setProvider("BC").build(),
                new JcaDigestCalculatorProviderBuilder().setProvider("BC").build()
                        .get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256))).getEncoded();

        assertAuthenticatedDecryptThrows(encrypted, "Authenticated attributes have no message-digest attribute");
    }

    // --- error handling -------------------------------------------------------

    @Test
    void encryptWithoutRecipientOptionsThrows() {
        CMSEnvelopeOptions options = baseOptions("aes-128-cbc");
        CMSException exception = assertThrows(CMSException.class, () -> new CMSEnvelope(options).encrypt());
        assertEquals("No options to create recipient info", exception.getMessage());
    }

    // --- test key/certificate generation -------------------------------------

    private static class Identity {
        final File certFile;
        final File keyFile;

        Identity(File certFile, File keyFile) {
            this.certFile = certFile;
            this.keyFile = keyFile;
        }
    }

    private Identity newIdentity(String keyType) throws Exception {
        KeyPair keyPair = generateKeyPair(keyType);
        // A DH key cannot sign, so its certificate is issued with a separate EC key.
        PrivateKey signingKey = keyType.equals("DH") ? generateKeyPair("EC").getPrivate() : keyPair.getPrivate();
        String signatureAlgorithm = keyType.equals("RSA") ? "SHA256withRSA" : "SHA256withECDSA";
        X509Certificate certificate = certificate(keyPair.getPublic(), signingKey, signatureAlgorithm);
        return new Identity(writeCertificate(certificate), writePrivateKey(keyPair.getPrivate()));
    }

    private KeyPair generateKeyPair(String keyType) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(keyType, "BC");
        if (keyType.equals("EC")) {
            generator.initialize(new ECGenParameterSpec("prime256v1"));
        } else if (keyType.equals("DH")) {
            // A standard group shared by both parties, as generating DH parameters is slow.
            DHParameters group = DHStandardGroups.rfc7919_ffdhe2048;
            generator.initialize(new DHParameterSpec(group.getP(), group.getG()));
        } else {
            generator.initialize(2048);
        }
        return generator.generateKeyPair();
    }

    private X509Certificate certificate(PublicKey publicKey, PrivateKey signingKey, String signatureAlgorithm)
            throws Exception {
        X500Name name = new X500Name("CN=jcrypto-test");
        long now = System.currentTimeMillis();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name, BigInteger.valueOf(now), new Date(now - 86400000L), new Date(now + 86400000L),
                name, publicKey);
        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithm)
                .setProvider("BC").build(signingKey);
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }

    private File writeCertificate(X509Certificate certificate) throws Exception {
        File file = new File(tempDir, "cert-" + (fileCounter++) + ".pem");
        try (JcaPEMWriter writer = new JcaPEMWriter(new FileWriter(file))) {
            writer.writeObject(certificate);
        }
        return file;
    }

    private File writePrivateKey(PrivateKey key) throws Exception {
        File file = new File(tempDir, "key-" + (fileCounter++) + ".pem");
        try (PemWriter writer = new PemWriter(new FileWriter(file))) {
            writer.writeObject(new PemObject("PRIVATE KEY", key.getEncoded()));
        }
        return file;
    }
}
