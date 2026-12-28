using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SimpleSign.Core.Crypto;

namespace SimpleSign.TestHelpers;

/// <summary>
/// Three-tier in-memory PKI: Root CA → Intermediate CA → Leaf signer.
/// Built specifically to exercise <c>ChainValidator</c>, <c>RevocationChecker</c>,
/// and PAdES-LTV paths that single self-signed certs short-circuit.
/// </summary>
/// <remarks>
/// Each cert is exported to PFX and re-imported so the private key is fully
/// usable on macOS, Windows, and Linux. Use <see cref="Dispose"/> to release
/// the underlying X509Certificate2 instances.
/// </remarks>
public sealed class SyntheticPki : IDisposable
{
    private readonly RSA _rootKey;
    private readonly RSA _intermediateKey;
    private readonly RSA _leafKey;

    /// <summary>Self-signed Root CA certificate (10y validity).</summary>
    public X509Certificate2 RootCa { get; }

    /// <summary>Intermediate CA signed by the Root (5y validity).</summary>
    public X509Certificate2 IntermediateCa { get; }

    /// <summary>End-entity leaf signed by the Intermediate (1y validity, has private key).</summary>
    public X509Certificate2 Leaf { get; }

    /// <summary>Optional CRL Distribution Point URL embedded in the leaf signer certificate.</summary>
    public string? CrlDistributionPoint { get; }

    /// <summary>Optional CRL Distribution Point URL embedded in the intermediate CA.</summary>
    public string? IntermediateCrlDistributionPoint { get; }

    /// <summary>Optional OCSP responder URL embedded in Intermediate and Leaf.</summary>
    public string? OcspResponder { get; }

    /// <summary>Optional CA Issuers URL embedded in the intermediate CA.</summary>
    public string? IntermediateCaIssuersUrl { get; }

    /// <summary>Optional CA Issuers URL embedded in the leaf certificate.</summary>
    public string? LeafCaIssuersUrl { get; }

    public SyntheticPki(
        string? crlDistributionPoint = null,
        string? ocspResponder = null,
        string? intermediateCrlDistributionPoint = null,
        string? intermediateCaIssuersUrl = null,
        string? leafCaIssuersUrl = null)
    {
        CrlDistributionPoint = crlDistributionPoint;
        IntermediateCrlDistributionPoint = intermediateCrlDistributionPoint ?? crlDistributionPoint;
        OcspResponder = ocspResponder;
        IntermediateCaIssuersUrl = intermediateCaIssuersUrl;
        LeafCaIssuersUrl = leafCaIssuersUrl;

        _rootKey = RSA.Create(2048);
        _intermediateKey = RSA.Create(2048);
        _leafKey = RSA.Create(2048);

        var notBefore = DateTimeOffset.UtcNow.AddDays(-1);

        RootCa = BuildRoot(_rootKey, notBefore, notBefore.AddYears(10));
        IntermediateCa = BuildIntermediate(_intermediateKey, RootCa, _rootKey, notBefore, notBefore.AddYears(5));
        Leaf = BuildLeaf(_leafKey, IntermediateCa, _intermediateKey, notBefore, notBefore.AddYears(1));
    }

    private static X509Certificate2 BuildRoot(RSA key, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        var req = new CertificateRequest(
            "CN=SimpleSign Synthetic Root CA, O=SimpleSign Tests",
            key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: true, pathLengthConstraint: 1, critical: true));
        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        req.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false));
        var cert = req.CreateSelfSigned(notBefore, notAfter);
        return ExportAndReload(cert);
    }

    private X509Certificate2 BuildIntermediate(RSA key, X509Certificate2 issuer, RSA issuerKey, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        var req = new CertificateRequest(
            "CN=SimpleSign Synthetic Intermediate CA, O=SimpleSign Tests",
            key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: true, pathLengthConstraint: 0, critical: true));
        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        req.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false));
        AddAuthorityKeyIdentifier(req, issuer);
        AddCrlAndOcspExtensions(req, IntermediateCrlDistributionPoint, IntermediateCaIssuersUrl);

        // Use a unique serial — required so revocation tests can distinguish certs.
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F; // ensure positive integer
        var cert = req.Create(issuer, notBefore, notAfter, serial);
        // Attach the private key to the resulting cert before exporting.
        var withKey = cert.CopyWithPrivateKey(key);
        return ExportAndReload(withKey);
    }

    private X509Certificate2 BuildLeaf(RSA key, X509Certificate2 issuer, RSA issuerKey, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        var req = new CertificateRequest(
            "CN=SimpleSign Synthetic Signer, O=SimpleSign Tests",
            key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, critical: true));
        req.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid("1.3.6.1.5.5.7.3.4") /* email protection — accepted by most validators */ },
                critical: false));
        req.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false));
        AddAuthorityKeyIdentifier(req, issuer);
        AddCrlAndOcspExtensions(req, CrlDistributionPoint, LeafCaIssuersUrl);

        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        var cert = req.Create(issuer, notBefore, notAfter, serial);
        var withKey = cert.CopyWithPrivateKey(key);
        return ExportAndReload(withKey);
    }

    private static void AddAuthorityKeyIdentifier(CertificateRequest req, X509Certificate2 issuer)
    {
        // Mirror the issuer's SubjectKeyIdentifier as our AuthorityKeyIdentifier.
        var ski = issuer.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault();
        if (ski is null)
        {
            return;
        }
        // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] OCTET STRING OPTIONAL, ... }
        byte[] keyIdBytes = Convert.FromHexString(ski.SubjectKeyIdentifier!);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteOctetString(keyIdBytes, new Asn1Tag(TagClass.ContextSpecific, 0));
        }
        req.CertificateExtensions.Add(new X509Extension("2.5.29.35", writer.Encode(), critical: false));
    }

    private void AddCrlAndOcspExtensions(
        CertificateRequest req,
        string? crlDistributionPoint,
        string? caIssuersUrl)
    {
        if (crlDistributionPoint is not null)
        {
            req.CertificateExtensions.Add(BuildCrlDistributionPointExtension(crlDistributionPoint));
        }
        if (OcspResponder is not null || caIssuersUrl is not null)
        {
            req.CertificateExtensions.Add(BuildAuthorityInfoAccessExtension(OcspResponder, caIssuersUrl));
        }
    }

    private static X509Extension BuildCrlDistributionPointExtension(string url)
    {
        // CRLDistributionPoints ::= SEQUENCE OF DistributionPoint
        // DistributionPoint ::= SEQUENCE { distributionPoint [0] EXPLICIT DistributionPointName OPTIONAL, ... }
        // DistributionPointName ::= CHOICE { fullName [0] GeneralNames }
        // GeneralName ::= [6] IA5String (URI)
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                    {
                        writer.WriteCharacterString(UniversalTagNumber.IA5String, url, new Asn1Tag(TagClass.ContextSpecific, 6));
                    }
                }
            }
        }
        return new X509Extension("2.5.29.31", writer.Encode(), critical: false);
    }

    private static X509Extension BuildAuthorityInfoAccessExtension(string? ocspUrl, string? caIssuersUrl)
    {
        // AuthorityInfoAccessSyntax ::= SEQUENCE OF AccessDescription
        // AccessDescription ::= SEQUENCE { accessMethod OID, accessLocation GeneralName }
        // id-ad-ocsp = 1.3.6.1.5.5.7.48.1
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            if (ocspUrl is not null)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1");
                    writer.WriteCharacterString(UniversalTagNumber.IA5String, ocspUrl, new Asn1Tag(TagClass.ContextSpecific, 6));
                }
            }

            if (caIssuersUrl is not null)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier("1.3.6.1.5.5.7.48.2");
                    writer.WriteCharacterString(UniversalTagNumber.IA5String, caIssuersUrl, new Asn1Tag(TagClass.ContextSpecific, 6));
                }
            }
        }
        return new X509Extension("1.3.6.1.5.5.7.1.1", writer.Encode(), critical: false);
    }

    private static X509Certificate2 ExportAndReload(X509Certificate2 cert)
    {
        const string password = "synthetic-pki";
        return CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx, password), password);
    }

    /// <summary>Returns the chain as <c>[Leaf, Intermediate, Root]</c>.</summary>
    public X509Certificate2[] Chain() => [Leaf, IntermediateCa, RootCa];

    /// <summary>Returns intermediates only (for embedding in CMS extra-certs).</summary>
    public X509Certificate2[] IntermediatesAndRoot() => [IntermediateCa, RootCa];

    /// <summary>
    /// Builds a DER-encoded CRL signed by the intermediate CA covering the leaf certificate.
    /// Serves as realistic revocation data for LTV collection in tests that require
    /// B-LT/B-LTA material. Pair with a local HTTP handler answering the CDP URL.
    /// </summary>
    public byte[] BuildLeafCrl() => BuildCrl(IntermediateCa, _intermediateKey);

    /// <summary>Builds an intermediate-signed CRL for the leaf with the given thisUpdate and nextUpdate (an expired CRL, for instance).</summary>
    public byte[] BuildLeafCrl(DateTimeOffset thisUpdate, DateTimeOffset nextUpdate) =>
        BuildCrl(IntermediateCa, _intermediateKey, null, thisUpdate, nextUpdate);

    /// <summary>Builds an intermediate-signed CRL for the leaf without nextUpdate (optional in RFC 5280).</summary>
    public byte[] BuildLeafCrlWithoutNextUpdate() =>
        BuildCrl(IntermediateCa, _intermediateKey, null, null, null, omitNextUpdate: true);

    /// <summary>Builds an issuer-signed CRL that revokes the leaf certificate.</summary>
    public byte[] BuildRevokedLeafCrl()
    {
        byte[] serial = Leaf.GetSerialNumber();
        Array.Reverse(serial);
        return BuildCrl(IntermediateCa, _intermediateKey, serial);
    }

    /// <summary>Builds a DER-encoded CRL signed by the root CA covering the intermediate CA.</summary>
    public byte[] BuildIntermediateCrl() => BuildCrl(RootCa, _rootKey);

    /// <summary>Builds a root-signed CRL that revokes the intermediate CA (revoked an hour ago).</summary>
    public byte[] BuildRevokedIntermediateCrl()
    {
        byte[] serial = IntermediateCa.GetSerialNumber();
        Array.Reverse(serial);
        return BuildCrl(RootCa, _rootKey, serial);
    }

    /// <summary>Builds an intermediate-signed CRL that revokes <paramref name="certificate"/> (issued by the intermediate).</summary>
    public byte[] BuildCrlRevoking(X509Certificate2 certificate)
    {
        byte[] serial = certificate.GetSerialNumber();
        Array.Reverse(serial);
        return BuildCrl(IntermediateCa, _intermediateKey, serial);
    }

    /// <summary>The leaf's private key as PKCS#8 PEM, for signing with tools outside .NET (pyHanko, OpenSSL).</summary>
    public string LeafPrivateKeyPem() => _leafKey.ExportPkcs8PrivateKeyPem();

    /// <summary>
    /// Issues an ECDSA P-256 signer under the intermediate CA, with the leaf's extensions (digitalSignature and
    /// nonRepudiation, emailProtection EKU, the leaf's CRL distribution point).
    /// </summary>
    /// <returns>The certificate, carrying its key, and the key as PKCS#8 PEM.</returns>
    public (X509Certificate2 Certificate, string PrivateKeyPem) IssueEcdsaSigner(string subject = "CN=SimpleSign Synthetic ECDSA Signer, O=SimpleSign Tests")
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, critical: true));
        req.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.4") }, critical: false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false));
        AddAuthorityKeyIdentifier(req, IntermediateCa);
        AddCrlAndOcspExtensions(req, CrlDistributionPoint, LeafCaIssuersUrl);

        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        var notBefore = IntermediateCa.NotBefore.ToUniversalTime().AddMinutes(1);
        // The intermediate's key is RSA: the request's own key cannot sign it, so the generator is given explicitly.
        using var cert = req.Create(IntermediateCa.SubjectName, X509SignatureGenerator.CreateForRSA(_intermediateKey, RSASignaturePadding.Pkcs1), notBefore, notBefore.AddYears(1), serial);
        using var withKey = cert.CopyWithPrivateKey(key);
        return (ExportAndReload(withKey), key.ExportPkcs8PrivateKeyPem());
    }

    /// <summary>
    /// Issues a time-stamping authority certificate under the intermediate CA: critical, exclusive
    /// timeStamping EKU, the leaf's CRL distribution point and OCSP responder. The certificate carries its key.
    /// </summary>
    /// <param name="subject">The subject.</param>
    /// <param name="notBefore">Start of validity; default a minute after the intermediate's. Not before the intermediate's.</param>
    /// <param name="notAfter">End of validity; default two years after <paramref name="notBefore"/> (in the past for an expired TSA).</param>
    public X509Certificate2 IssueTimestampingCertificate(
        string subject = "CN=SimpleSign Synthetic TSA, O=SimpleSign Tests",
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, critical: true));
        req.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, critical: true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false));
        AddAuthorityKeyIdentifier(req, IntermediateCa);
        AddCrlAndOcspExtensions(req, CrlDistributionPoint, LeafCaIssuersUrl);

        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        var from = notBefore ?? IntermediateCa.NotBefore.ToUniversalTime().AddMinutes(1);
        using var cert = req.Create(IntermediateCa, from, notAfter ?? from.AddYears(2), serial);
        using var withKey = cert.CopyWithPrivateKey(key);
        return ExportAndReload(withKey);
    }

    /// <summary>
    /// Another root's cross-signature of the root: a certificate with the root's name and key, issued by
    /// <paramref name="subject"/>, with a CRL distribution point and no caIssuers URL (as Sectigo's time-stamping root).
    /// </summary>
    /// <returns>The cross-signed root, the other root (both without private key) and the other root's CRL.</returns>
    public (X509Certificate2 CrossSigned, X509Certificate2 OtherRoot, byte[] Crl) CrossSignRoot(
        string crlUrl, string subject = "CN=SimpleSign Synthetic Older Root CA, O=SimpleSign Tests")
    {
        using var otherKey = RSA.Create(2048);
        var otherRequest = new CertificateRequest(subject, otherKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        otherRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, critical: true));
        otherRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        otherRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(otherRequest.PublicKey, critical: false));
        DateTimeOffset notBefore = RootCa.NotBefore.ToUniversalTime();
        DateTimeOffset notAfter = RootCa.NotAfter.ToUniversalTime();
        using var other = otherRequest.CreateSelfSigned(notBefore, notAfter);

        var request = new CertificateRequest(RootCa.SubjectName, _rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        AddAuthorityKeyIdentifier(request, other);
        request.CertificateExtensions.Add(BuildCrlDistributionPointExtension(crlUrl));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var cross = request.Create(other, notBefore, notAfter, serial);
        return (CertificateLoader.LoadCertificate(cross.RawData), CertificateLoader.LoadCertificate(other.RawData), BuildCrl(other, otherKey));
    }

    private static byte[] BuildCrl(
        X509Certificate2 issuer, RSA issuerKey, byte[]? revokedSerial = null,
        DateTimeOffset? thisUpdate = null, DateTimeOffset? nextUpdate = null, bool omitNextUpdate = false)
    {
        var tbsWriter = new AsnWriter(AsnEncodingRules.DER);
        using (tbsWriter.PushSequence())
        {
            using (tbsWriter.PushSequence())
            {
                tbsWriter.WriteObjectIdentifier("1.2.840.113549.1.1.11");
                tbsWriter.WriteNull();
            }

            tbsWriter.WriteEncodedValue(issuer.SubjectName.RawData);
            tbsWriter.WriteUtcTime(thisUpdate ?? DateTimeOffset.UtcNow.AddDays(-1));
            if (!omitNextUpdate)
            {
                tbsWriter.WriteUtcTime(nextUpdate ?? DateTimeOffset.UtcNow.AddDays(30));
            }

            if (revokedSerial is not null)
            {
                using (tbsWriter.PushSequence())
                {
                    using (tbsWriter.PushSequence())
                    {
                        tbsWriter.WriteIntegerUnsigned(revokedSerial);
                        tbsWriter.WriteUtcTime(DateTimeOffset.UtcNow.AddHours(-1));
                    }
                }
            }
        }

        byte[] tbs = tbsWriter.Encode();
        byte[] signature = issuerKey.SignData(tbs, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var crlWriter = new AsnWriter(AsnEncodingRules.DER);
        using (crlWriter.PushSequence())
        {
            crlWriter.WriteEncodedValue(tbs);
            using (crlWriter.PushSequence())
            {
                crlWriter.WriteObjectIdentifier("1.2.840.113549.1.1.11");
                crlWriter.WriteNull();
            }

            crlWriter.WriteBitString(signature);
        }

        return crlWriter.Encode();
    }

    public void Dispose()
    {
        Leaf.Dispose();
        IntermediateCa.Dispose();
        RootCa.Dispose();
        _leafKey.Dispose();
        _intermediateKey.Dispose();
        _rootKey.Dispose();
    }
}
