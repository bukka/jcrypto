package eu.bukka.jcrypto.cms;

import eu.bukka.jcrypto.options.CMSEnvelopeOptions;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.RecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator;

import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;

public class RecipientInfoGeneratorFactory extends RecipientData {
    public RecipientInfoGeneratorFactory(CMSEnvelopeOptions options) {
        super(options);
    }

    private RecipientInfoGenerator createForKEK() {
        return new JceKEKRecipientInfoGenerator(getSecretKeyId(), getSecretKey()).setProvider("BC");
    }

    /**
     * Key-encryption cipher of a password recipient. PWRI-KEK (RFC 3211) wraps the content key with a
     * CBC cipher, so an AEAD content cipher defaults to the CBC cipher of the same key size.
     */
    private ASN1ObjectIdentifier getPasswordKeyAlgorithm() throws CMSException {
        Algorithm keyAlgorithm = getKeyAlgorithm();
        ASN1ObjectIdentifier identifier = keyAlgorithm.getIdentifier();
        if (!keyAlgorithm.isAuthenticated()) {
            return identifier;
        }
        if (options.getKeyAlgorithm() != null) {
            throw new CMSException("Password recipient key algorithm must be a CBC cipher: "
                    + options.getKeyAlgorithm());
        }
        if (identifier.equals(CMSAlgorithm.AES128_GCM)) {
            return CMSAlgorithm.AES128_CBC;
        } else if (identifier.equals(CMSAlgorithm.AES256_GCM)) {
            return CMSAlgorithm.AES256_CBC;
        }
        throw new CMSException("No default password recipient key algorithm for " + options.getAlgorithm());
    }

    private RecipientInfoGenerator createForPassword() throws CMSException {
        return new JcePasswordRecipientInfoGenerator(getPasswordKeyAlgorithm(),
                options.getPassword().toCharArray()).setProvider("BC");
    }

    private ASN1ObjectIdentifier getKeyAgreeOID() throws CMSException {
        if (getSenderCertificate().getPublicKey().getAlgorithm().equalsIgnoreCase("DH")) {
            // The key agreement algorithm of RFC 3370 rather than the PKCS#3 key type. BouncyCastle always
            // writes the sender public key as the originator key, which is the ESDH form, and it is also
            // the only DH variant that OpenSSL supports.
            return PKCSObjectIdentifiers.id_alg_ESDH;
        } else {
            return CMSAlgorithm.ECDH_SHA256KDF;
        }
    }

    private ASN1ObjectIdentifier getKeyEncOID() throws CMSException {
        return CMSAlgorithm.AES128_WRAP;
    }

    private RecipientInfoGenerator createForKeyAgree() throws CMSException {
        try {
            JceKeyAgreeRecipientInfoGenerator generator = new JceKeyAgreeRecipientInfoGenerator(getKeyAgreeOID(),
                    getPrivateKey(), getSenderCertificate().getPublicKey(), getKeyEncOID());
            return generator.addRecipient(getRecipientCertificate()).setProvider("BC");
        } catch (CMSException|CertificateEncodingException e) {
            throw new CMSException("Failed to create KeyAgree recipient info generator", e);
        }
    }

    private RecipientInfoGenerator createForKeyTrans() throws CMSException {
        try {
            return new JceKeyTransRecipientInfoGenerator(getCertificate()).setProvider("BC");
        } catch (CertificateException e) {
            throw new CMSException("Failed to create KeyTrans recipient info generator", e);
        }
    }

    public RecipientInfoGenerator create() throws CMSException {
        if (options.getCertificateFile() != null) {
            return createForKeyTrans();
        } else if (options.getSenderCertificateFile() != null) {
            return createForKeyAgree();
        } else if (options.getSecretKey() != null && options.getSecretKeyIdentifier() != null) {
            return createForKEK();
        } else if (options.getPassword() != null) {
            return createForPassword();
        } else {
            throw new CMSException("No options to create recipient info");
        }
    }
}
