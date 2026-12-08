# jCrypto TODO list

## Cipher
- test and validate IV length
    - for example CTR accepts only 20 bytes

## CMS

### Fixes
- Password recipient: add decrypt (fails with "No options to create recipient ID") and handle AEAD
  content ciphers, as `--key-algorithm` defaults to `--cipher` and GCM is not a valid key-encryption cipher
- DH key agreement fails with "Unknown key agreement algorithm": use `id_alg_SSDH` / `id_alg_ESDH`
  instead of the PKCS#3 `dhKeyAgreement` OID
- ML-DSA / SLH-DSA signing: `SignatureAlgorithm` maps `ML-DSA-*` keys to `SHA256withDSA`
- ML-KEM certificates: `--cert` writes a KeyTrans recipient instead of a KEMRecipientInfo and decrypt of
  a KEMRecipientInfo fails (`JceKEMRecipientInfoGenerator`, `JceKEMEnvelopedRecipient`)
- Detect the structure on decrypt from the ContentInfo content type instead of requiring a matching
  `-c` / `--content-type`
- Report a proper error when no recipient matches and when KEK decrypt has no `--secret-key-id`
  (both end in a NullPointerException)
- Allow `--unauth-attr` for enveloped-data (`setUnprotectedAttributeGenerator`)

### Recipients
- Multiple recipients (repeatable options)
- RSA-OAEP for KeyTrans
- Ephemeral-static ECDH (no sender certificate), configurable KDF digest and key wrap
  (fixed to `ECDH_SHA256KDF` and `AES128_WRAP`), X25519 / X448
- Password recipient PRF, salt and iteration count
- Subject key identifier for recipient and signer identifiers
- Keys from a key store / PKCS11 (as in pkey) and encrypted private keys

### Content encryption
- More ciphers: AES-192, AES-CCM, ChaCha20-Poly1305, 3DES, Camellia
    - share the cipher mapping that is duplicated in CMSData, RecipientData and SMIMEData

### Signed-data
- RSA-PSS and SHA-3 digests
- Multiple signers, additional certificates, no certificates, CRLs
- Signing without signed attributes, custom signed / unsigned attributes, CAdES, counter signatures
- Certificate chain validation on verify (trust anchors)
    - `--signer-cert` is applied to every signer

### Other
- CompressedData, EncryptedData and DigestedData content types
- Streaming generators and parsers (`--stream` has no effect on cms)
- Replace the classes in `eu.bukka.jcrypto.bc` with the ones that are now in Bouncy Castle 1.84
- Add OpenSSL interop examples for the above (OAEP, PSS, password, ML-DSA, ML-KEM, multiple recipients)

## Mail
- Add SMIMEEnvelope tests
- S/MIME sign / verify and compress

## PKey
- generate cert signer should not be just for ECDH
  - make it generic
