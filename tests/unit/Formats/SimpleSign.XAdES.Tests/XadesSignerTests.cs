using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Shouldly;
using SimpleSign.Core.Revocation;
using SimpleSign.Core.Constants;
using SimpleSign.Core.Crypto;
using SimpleSign.Core.Signing;
using SimpleSign.TestHelpers;
using SimpleSign.XAdES;
using SimpleSign.XAdES.Constants;
using Xunit;

namespace SimpleSign.XAdES.Tests;

[Trait("Category", "Unit")]
public sealed class XadesSignerTests
{
    private static readonly X509Certificate2 s_cert = TestCertificateFactory.CreateSelfSignedCert("CN=XAdES Test, O=Tests");

    private static readonly X509Certificate2 s_ecdsaCert = TestCertificateFactory.CreateEcdsaCert(ECCurve.NamedCurves.nistP256, "CN=ECDSA XAdES Test, O=Tests");
    private static readonly X509Certificate2 s_rsaPssCert = TestCertificateFactory.CreatePssSelfSignedCert(HashAlgorithmName.SHA256, 2048, "CN=RSA-PSS XAdES Test, O=Tests");

    private static readonly RSA s_tsaKey = RSA.Create(2048);
    private static readonly X509Certificate2 s_tsaCert = CreateTsaCert(s_tsaKey);

    private static readonly X509Certificate2 s_certNoKey = CreateCertWithoutPrivateKey();

    private static X509Certificate2 CreateCertWithoutPrivateKey()
    {
        using RSA key = RSA.Create(2048);
        var req = new CertificateRequest("CN=No Key, O=Tests", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        return X509CertificateLoader.LoadCertificate(cert.RawData);
    }

    private static X509Certificate2 CreateTsaCert(RSA key)
    {
        var req = new CertificateRequest("CN=Test TSA, O=Tests", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, critical: true));
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        return X509CertificateLoader.LoadCertificate(cert.RawData);
    }

    [Fact]
    public async Task SignAsync_BasicEnveloped_ReturnsValidSignature()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc><id>123</id><content>test</content></doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .SignAsync();

        signed.ShouldNotBeNull();
        signed.Length.ShouldBeGreaterThan(xmlBytes.Length);

        string signedText = System.Text.Encoding.UTF8.GetString(signed);
        signedText.ShouldContain("<Signature");
        signedText.ShouldContain("QualifyingProperties");
        signedText.ShouldContain("SignedProperties");
        signedText.ShouldContain("SigningCertificateV2");
        signedText.ShouldContain("SigningTime");
    }

    [Fact]
    public async Task SignAsync_WithXadesSignerBuilder_ProducesValidResult()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root><data>test</data></root>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        var result = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithLevel(AdesBaselineProfile.Basic())
            .SignWithDetailsAsync();

        result.SignedArtifact.ShouldNotBeNull();
        result.HasSignatureTimestamp.ShouldBeFalse();
        result.HasLongTermValidationMaterial.ShouldBeFalse();
        result.HasArchiveTimestamp.ShouldBeFalse();
        result.RequestedLevel.ShouldBe(AdesBaselineLevel.Basic);
        result.AchievedLevel.ShouldBe(AdesBaselineLevel.Basic);
    }

    [Fact]
    public async Task SignAsync_WithHashAlgorithm_ChangesDigestMethod()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>hash test</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithHashAlgorithm(System.Security.Cryptography.HashAlgorithmName.SHA512)
            .SignAsync();

        string signedText = System.Text.Encoding.UTF8.GetString(signed);
        signedText.ShouldContain("sha512");
    }

    [Fact]
    public async Task SignAsync_WithExternalSigner_Ecdsa_WritesTheXmlDsigSignatureValue()
    {
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?><doc><id>ecdsa</id></doc>");
        using X509Certificate2 publicCertificate = X509CertificateLoader.LoadCertificate(s_ecdsaCert.RawData);

        // An external signer returns ECDSA as a DER SEQUENCE { r, s }; ds:SignatureValue holds r || s (XMLDSig Core §6.4.3).
        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithExternalSigner(publicCertificate, new DelegatingExternalSigner(data =>
            {
                using ECDsa key = s_ecdsaCert.GetECDsaPrivateKey()!;
                return Task.FromResult(key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
            }))
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, [s_ecdsaCert]);
        result.IsValid.ShouldBeTrue(string.Join("; ", result.Errors));
        var document = new System.Xml.XmlDocument { PreserveWhitespace = true };
        document.Load(new MemoryStream(signed));
        Convert.FromBase64String(document.GetElementsByTagName("SignatureValue", "http://www.w3.org/2000/09/xmldsig#")[0]!.InnerText).Length.ShouldBe(64);
    }

    [Fact]
    public async Task SignAsync_WithExternalSigner_ReturnsValidSignature()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>external</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithExternalSigner(s_cert, new DelegatingExternalSigner(
                async data =>
                {
                    using var rsa = s_cert.GetRSAPrivateKey()!;
                    return await Task.FromResult(rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
                }))
            .WithSignatureAlgorithm("1.2.840.113549.1.1.11")
            .SignAsync();

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(signed, trustAnchors: [s_cert]);

        string diag = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings);
        Assert.True(result.IsValid, diag);
        Assert.NotNull(result.SignerCertificate);
        Assert.Equal(s_cert.Thumbprint, result.SignerCertificate.Thumbprint);
    }

    [Fact]
    public async Task SignAsync_HashAlgorithmNotSupported_ThrowsException()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>bad hash</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        var ex = await Should.ThrowAsync<SigningException>(async () =>
        {
            await XadesSigner.Document(xmlBytes)
                .WithCertificate(s_cert)
                .WithHashAlgorithm(System.Security.Cryptography.HashAlgorithmName.MD5)
                .SignAsync();
        });
        ex.Reason.ShouldBe(SigningErrorReason.AlgorithmNotPermitted);
    }

    [Fact]
    public async Task SignAsync_WithAllOptions_ProducesFullResult()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>all options</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        var result = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithHashAlgorithm(System.Security.Cryptography.HashAlgorithmName.SHA384)
            .WithLevel(AdesBaselineProfile.Basic())
            .WithForm(XadesForm.Enveloped)
            .WithSigningTime(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero))
            .WithCommitmentType(global::SimpleSign.Core.Signing.CommitmentType.ProofOfOrigin)
            .WithSignaturePolicy("1.2.3.4.5", "https://example.com/policy")
            .SignWithDetailsAsync();

        result.SignedArtifact.ShouldNotBeNull();
        string signedText = System.Text.Encoding.UTF8.GetString(result.SignedArtifact);
        signedText.ShouldContain("1.2.840.113549.1.9.16.6.1");
        signedText.ShouldContain("2026-06-15T12:00:00Z");
    }

    [Fact]
    public async Task SignAsync_WithSignerRolesAndDataObjectFormat_IncludesElements()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>roles test</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        var result = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithSignerRoles(["Manager", "Approver"])
            .WithDataObjectFormat(new DataObjectFormat
            {
                ObjectReference = "",
                MimeType = "text/xml"
            })
            .SignWithDetailsAsync();

        result.SignedArtifact.ShouldNotBeNull();
        string signedText = System.Text.Encoding.UTF8.GetString(result.SignedArtifact);
        signedText.ShouldContain("SignerRole");
        signedText.ShouldContain("ClaimedRoles");
        signedText.ShouldContain("ClaimedRole");
        signedText.ShouldContain("Manager");
        signedText.ShouldContain("Approver");
        signedText.ShouldContain("DataObjectFormat");
        signedText.ShouldContain("MimeType");
        signedText.ShouldContain("text/xml");
    }

    [Fact]
    public async Task SignAsync_WithSignatureProductionPlace_WritesTheV2PropertyInSchemaOrder()
    {
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>place</doc>");

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithSignaturePolicy("1.2.3.4.5", "https://example.com/policy")
            .WithSignatureProductionPlace(new SignatureProductionPlace
            {
                City = "São Paulo",
                StreetAddress = "Av. Paulista, 1000",
                StateOrProvince = "SP",
                PostalCode = "01310-100",
                CountryName = "BR",
            })
            .WithSignerRole("Diretor")
            .SignAsync();

        var (properties, ns) = SignedSignatureProperties(signed);
        properties.ChildNodes.OfType<System.Xml.XmlElement>().Select(e => e.LocalName).ShouldBe(
            ["SigningTime", "SigningCertificateV2", "SignaturePolicyIdentifier", "SignatureProductionPlaceV2", "SignerRoleV2"]);
        var place = properties.SelectSingleNode("xades:SignatureProductionPlaceV2", ns)!;
        place.ChildNodes.OfType<System.Xml.XmlElement>().Select(e => (e.LocalName, e.NamespaceURI, e.InnerText)).ShouldBe(
        [
            ("City", "http://uri.etsi.org/01903/v1.3.2#", "São Paulo"),
            ("StreetAddress", "http://uri.etsi.org/01903/v1.3.2#", "Av. Paulista, 1000"),
            ("StateOrProvince", "http://uri.etsi.org/01903/v1.3.2#", "SP"),
            ("PostalCode", "http://uri.etsi.org/01903/v1.3.2#", "01310-100"),
            ("CountryName", "http://uri.etsi.org/01903/v1.3.2#", "BR"),
        ]);
    }

    [Fact]
    public async Task SignAsync_WithSignatureProductionPlace_WritesOnlyTheFieldsThatAreSetAndValidates()
    {
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>place</doc>");

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithSignatureProductionPlace(new SignatureProductionPlace { City = "Recife", CountryName = " " })
            .SignAsync();

        var (properties, ns) = SignedSignatureProperties(signed);
        var place = properties.SelectSingleNode("xades:SignatureProductionPlaceV2", ns)!;
        place.ChildNodes.OfType<System.Xml.XmlElement>().Select(e => e.LocalName).ShouldBe(["City"]);
        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_cert]);
        result.IsValid.ShouldBeTrue(string.Join("; ", result.Errors));
    }

    [Theory]
    [InlineData(XadesForm.Enveloping)]
    [InlineData(XadesForm.Detached)]
    public async Task SignAsync_WithSignatureProductionPlace_IsWrittenInTheStandaloneForms(XadesForm form)
    {
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>place</doc>");
        var builder = XadesSigner.Document(xmlBytes).WithCertificate(s_cert).WithForm(form)
            .WithSignatureProductionPlace(new SignatureProductionPlace { City = "Recife" });

        byte[] signed = await (form == XadesForm.Detached ? builder.WithDataUri("document.xml") : builder).SignAsync();

        var (properties, ns) = SignedSignatureProperties(signed);
        properties.SelectSingleNode("xades:SignatureProductionPlaceV2/xades:City", ns)!.InnerText.ShouldBe("Recife");
    }

    [Fact]
    public async Task SignAsync_ExternalSignerWithSignatureProductionPlace_SignsThePropertyAndValidates()
    {
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>place</doc>");

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithExternalSigner(s_cert, new DelegatingExternalSigner(data =>
            {
                using var rsa = s_cert.GetRSAPrivateKey()!;
                return Task.FromResult(rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            }))
            .WithSignatureAlgorithm("1.2.840.113549.1.1.11")
            .WithSignatureProductionPlace(new SignatureProductionPlace { City = "Recife" })
            .SignAsync();

        var (properties, ns) = SignedSignatureProperties(signed);
        properties.SelectSingleNode("xades:SignatureProductionPlaceV2/xades:City", ns)!.InnerText.ShouldBe("Recife");
        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_cert]);
        result.IsValid.ShouldBeTrue(string.Join("; ", result.Errors));
    }

    [Fact]
    public async Task SignAsync_ProductionPlaceWithThe132Form_WritesTheLegacyPropertyAndValidates()
    {
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>place</doc>");

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithSigningCertificateForm(XadesSigningCertificateForm.V1)
            .WithSignatureProductionPlace(new SignatureProductionPlace
            {
                City = "São Paulo",
                StateOrProvince = "SP",
                PostalCode = "01310-100",
                CountryName = "BR",
            })
            .WithSignerRole("Diretor")
            .SignAsync();

        var (properties, ns) = SignedSignatureProperties(signed);
        properties.ChildNodes.OfType<System.Xml.XmlElement>().Select(e => e.LocalName).ShouldBe(
            ["SigningTime", "SigningCertificate", "SignatureProductionPlace", "SignerRole"]);
        properties.SelectSingleNode("xades:SignatureProductionPlace", ns)!
            .ChildNodes.OfType<System.Xml.XmlElement>().Select(e => (e.LocalName, e.InnerText)).ShouldBe(
            [("City", "São Paulo"), ("StateOrProvince", "SP"), ("PostalCode", "01310-100"), ("CountryName", "BR")]);
        new XadesSignatureValidator().Validate(signed).IsSignatureValid.ShouldBeTrue();
    }

    [Fact]
    public async Task SignAsync_StreetAddressWithThe132Form_IsRefused()
    {
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes("<doc>place</doc>");
        var builder = XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithSigningCertificateForm(XadesSigningCertificateForm.V1)
            .WithSignatureProductionPlace(new SignatureProductionPlace { City = "Recife", StreetAddress = "Rua da Aurora, 1" });

        var exception = await Should.ThrowAsync<SigningException>(() => builder.SignAsync());

        exception.Message.ShouldContain("SignatureProductionPlaceV2");
    }

    [Fact]
    public void Builder_WithSignatureProductionPlace_Null_Throws() =>
        Should.Throw<ArgumentNullException>(() => XadesSigner.Document([]).WithSignatureProductionPlace(null!));

    [Fact]
    public void Builder_WithSignatureProductionPlace_NoField_Throws() =>
        Should.Throw<ArgumentException>(() => XadesSigner.Document([]).WithSignatureProductionPlace(new SignatureProductionPlace { City = " " }));

    private static (System.Xml.XmlNode Properties, System.Xml.XmlNamespaceManager Ns) SignedSignatureProperties(byte[] signed)
    {
        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        using var stream = new MemoryStream(signed);
        doc.Load(stream);
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("xades", "http://uri.etsi.org/01903/v1.3.2#");
        return (doc.SelectSingleNode("//xades:SignedSignatureProperties", ns)!, ns);
    }

    [Fact]
    public async Task SignThenValidate_RoundTrip_ReturnsIsValid()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>roundtrip</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .SignAsync();

        var signedStr = System.Text.Encoding.UTF8.GetString(signed);
        var validator = new XadesSignatureValidator();
        var result = validator.Validate(signed, trustAnchors: [s_cert]);

        var details = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings) +
                       $" | IsSignatureValid={result.IsSignatureValid}" +
                       $" | IsIntegrityValid={result.IsIntegrityValid}" +
                       $" | IsCertificateChainValid={result.IsCertificateChainValid}" +
                       $" | SignerCert={result.SignerCertificate?.Thumbprint}" +
                       " | XML=" + signedStr.Substring(0, Math.Min(signedStr.Length, 500));
        Assert.True(result.IsValid, details);
        Assert.NotNull(result.SignerCertificate);
        Assert.Equal(s_cert.Thumbprint, result.SignerCertificate.Thumbprint);
    }

    [Fact]
    public void Validate_NullInput_Throws()
    {
        var validator = new XadesSignatureValidator();
        Should.Throw<ArgumentNullException>(() => validator.Validate(null!));
    }

    [Fact]
    public void Validate_NoSignature_ReturnsErrors()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>no sig</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(xmlBytes);

        result.IsValid.ShouldBeFalse();
        result.Errors.ShouldNotBeEmpty();
    }

    [Fact]
    public async Task Validate_SignatureTimeStampValid_ReturnsTrue()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>timestamp test</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .SignAsync();

        // Extract signature value and embed a synthetic timestamp token
        byte[] tsXml = EmbedSyntheticTimestamp(signed);

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(tsXml, trustAnchors: [s_cert]);

        string diag = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings);
        result.HasValidSignatureTimeStamp.ShouldBe(true, diag);
    }

    [Fact]
    public async Task SignAsync_Timestamped_RequestsCanonicalSignatureValueFromTsa()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>canonical timestamp</doc>";
        var tsaFactory = new CapturingTimestampFactory();

        byte[] signed = await new XadesSignerBuilder(System.Text.Encoding.UTF8.GetBytes(xml), tsaFactory)
            .WithCertificate(s_cert)
            .WithLevel(AdesBaselineProfile.Timestamped(
                new TimestampOptions(new Uri("https://tsa.example.test"))))
            .SignAsync();

        byte[] canonicalInput = XadesSignatureBuilder.CreateSignatureTimeStampInput(signed);
        tsaFactory.LastTimestampInput.ShouldBe(canonicalInput);

        byte[] token = XadesSignatureBuilder.ExtractSignatureTimeStamp(signed)!;
        TimestampClient.ValidateTimestampToken(token, canonicalInput, HashAlgorithmName.SHA256);
    }

    [Fact]
    public async Task Validate_SignatureTimeStampHashMismatch_ReturnsFalse()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>bad ts</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .SignAsync();

        // Create a token with a DIFFERENT signature value hash
        byte[] tsXml = EmbedSyntheticTimestamp(signed, tamperHash: true);

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(tsXml, trustAnchors: [s_cert]);

        string diag = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings);
        result.HasValidSignatureTimeStamp.ShouldBe(false, diag);
        result.DetectedLevel.ShouldBe(AdesBaselineLevel.Timestamped);
        result.IsSignatureValid.ShouldBeTrue(diag);
        result.IsIntegrityValid.ShouldBeTrue(diag);
        result.IsTsaTrusted.ShouldBeNull(diag);
    }

    [Fact]
    public async Task Validate_NoSignatureTimeStamp_ReturnsNull()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>no ts</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithLevel(AdesBaselineProfile.Basic())
            .SignAsync();

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(signed, trustAnchors: [s_cert]);

        string diag = "Warnings: " + string.Join("; ", result.Warnings);
        result.HasValidSignatureTimeStamp.ShouldBeNull(diag);
    }

    [Fact]
    public async Task Validate_SignatureTimeStampMalformedToken_ReturnsFalse()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>malformed ts</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .SignAsync();

        // Use XML manipulation to embed a SignatureTimeStamp with garbage token
        byte[] tsXml = EmbedMalformedTimestamp(signed);

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(tsXml, trustAnchors: [s_cert]);

        string diag = "Warnings: " + string.Join("; ", result.Warnings);
        result.HasValidSignatureTimeStamp.ShouldBe(false, diag);
        result.DetectedLevel.ShouldBe(AdesBaselineLevel.Timestamped);
        result.IsSignatureValid.ShouldBeTrue(diag);
        result.IsIntegrityValid.ShouldBeTrue(diag);
        result.IsTsaTrusted.ShouldBeNull(diag);
    }

    [Fact]
    public async Task Validate_MalformedLtvData_ReturnsInvalid()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>ltv test</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .SignAsync();

        // Add CertificateValues with the signer cert and RevocationValues with
        // a dummy but structurally valid OCSP response
        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(signed));
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
        ns.AddNamespace("xades", XadesUris.XadesNamespace);

        if (doc.SelectSingleNode("//ds:Signature", ns) is not System.Xml.XmlElement sigEl)
        {
            Assert.Fail("No Signature element found");
            return;
        }

        // Find or create QualifyingProperties inside Object
        if (sigEl.SelectSingleNode("ds:Object/xades:QualifyingProperties", ns) is not System.Xml.XmlElement qp)
        {
            Assert.Fail("No QualifyingProperties found");
            return;
        }

        var usp = EnsureTestUnsignedSignatureProperties(doc, qp, ns);

        // Add CertificateValues with the signer cert
        var cv = doc.CreateElement("CertificateValues", XadesUris.XadesNamespace);
        cv.SetAttribute("Id", "CV-test");
        var ec = doc.CreateElement("EncapsulatedX509Certificate", XadesUris.XadesNamespace);
        ec.InnerText = Convert.ToBase64String(s_cert.RawData);
        cv.AppendChild(ec);
        usp.AppendChild(cv);

        // Add RevocationValues with a dummy OCSP response (minimal SEQUENCE)
        var rv = doc.CreateElement("RevocationValues", XadesUris.XadesNamespace);
        rv.SetAttribute("Id", "RV-test");
        var ocspVals = doc.CreateElement("OCSPValues", XadesUris.XadesNamespace);
        var ocspEnc = doc.CreateElement("EncapsulatedOCSPValue", XadesUris.XadesNamespace);
        // Craft a minimal OCSP response: just a SEQUENCE with nothing inside
        byte[] minimalOcsp = [0x30, 0x00]; // DER SEQUENCE (empty)
        ocspEnc.InnerText = Convert.ToBase64String(minimalOcsp);
        ocspVals.AppendChild(ocspEnc);
        rv.AppendChild(ocspVals);
        usp.AppendChild(rv);

        using var ms = new MemoryStream();
        doc.Save(ms);
        byte[] ltvXml = ms.ToArray();

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(ltvXml, trustAnchors: [s_cert]);

        string diag = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings);
        result.IsLtvDataValid.ShouldBe(false, diag);
        result.DetectedLevel.ShouldBe(AdesBaselineLevel.LongTerm);
        result.IsSignatureValid.ShouldBeTrue(diag);
        result.IsIntegrityValid.ShouldBeTrue(diag);
    }

    private static byte[] EmbedMalformedTimestamp(byte[] signedXml)
    {
        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(signedXml));
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
        ns.AddNamespace("xades", XadesUris.XadesNamespace);

        if (doc.SelectSingleNode("//ds:Signature", ns) is not System.Xml.XmlElement signature)
        {
            throw new InvalidOperationException("Signature element not found.");
        }

        // Find QualifyingProperties inside ds:Object
        if (signature.SelectSingleNode("ds:Object/xades:QualifyingProperties", ns) is not System.Xml.XmlElement qp)
        {
            throw new InvalidOperationException("QualifyingProperties not found.");
        }

        var usp = EnsureTestUnsignedSignatureProperties(doc, qp, ns);

        // Add a SignatureTimeStamp with garbage content ("AAAA" is invalid base64 token)
        var tsElement = doc.CreateElement("SignatureTimeStamp", XadesUris.XadesNamespace);
        tsElement.SetAttribute("Id", "TS-malformed");
        var encElement = doc.CreateElement("EncapsulatedTimeStamp", XadesUris.XadesNamespace);
        encElement.InnerText = "AAAA"; // well-formed base64 but not a valid DER/BER CMS token
        tsElement.AppendChild(encElement);
        usp.AppendChild(tsElement);

        using var ms = new MemoryStream();
        doc.Save(ms);
        return ms.ToArray();
    }

    private static byte[] EmbedSyntheticTimestamp(byte[] signedXml, bool tamperHash = false)
    {
        // Build the ETSI SignatureTimeStamp input before adding unsigned properties.
        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(signedXml));
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
        ns.AddNamespace("xades", "http://uri.etsi.org/01903/v1.3.2#");

        if (doc.SelectSingleNode("//ds:Signature/ds:SignatureValue", ns) is not System.Xml.XmlElement)
        {
            throw new InvalidOperationException("No SignatureValue found.");
        }

        byte[] timestampInput = XadesSignatureBuilder.CreateSignatureTimeStampInput(signedXml);
        byte[] preImageHash = SHA256.HashData(tamperHash ? "wrong-data"u8 : timestampInput);

        // Build a synthetic RFC 3161 timestamp token
        byte[] tokenBytes = BuildSyntheticTsaToken(s_tsaKey, s_tsaCert, preImageHash);

        // Embed the token into UnsignedProperties (like XadesSignatureBuilder.EmbedSignatureTimeStamp)
        if (doc.SelectSingleNode("//ds:Signature", ns) is not System.Xml.XmlElement signature)
        {
            throw new InvalidOperationException("Signature element not found.");
        }

        // Find or create QualifyingProperties inside ds:Object
        if (signature.SelectSingleNode("ds:Object/xades:QualifyingProperties", ns) is not System.Xml.XmlElement qp)
        {
            // Create QualifyingProperties directly on signature for B-B (no Object yet)
            qp = doc.CreateElement("QualifyingProperties", XadesUris.XadesNamespace);
            qp.SetAttribute("Target", "#" + signature.GetAttribute("Id"));
            // Check if there's an Object element to nest inside
            var obj = signature.SelectSingleNode("ds:Object", ns);
            if (obj is not null)
            {
                obj.AppendChild(qp);
            }
            else
            {
                signature.AppendChild(qp);
            }
        }

        var usp = EnsureTestUnsignedSignatureProperties(doc, qp, ns);

        var tsElement = doc.CreateElement("SignatureTimeStamp", XadesUris.XadesNamespace);
        tsElement.SetAttribute("Id", "TS-" + Guid.NewGuid().ToString("N")[..8]);
        var encElement = doc.CreateElement("EncapsulatedTimeStamp", XadesUris.XadesNamespace);
        encElement.InnerText = Convert.ToBase64String(tokenBytes);
        tsElement.AppendChild(encElement);
        usp.AppendChild(tsElement);

        using var ms = new MemoryStream();
        doc.Save(ms);
        return ms.ToArray();
    }

    private static byte[] BuildSyntheticTsaToken(RSA signerKey, X509Certificate2 signerCert, byte[] preImageHash)
    {
        // Build TSTInfo
        byte[] tstInfoBytes;
        {
            var w = new AsnWriter(AsnEncodingRules.DER);
            using (w.PushSequence())
            {
                w.WriteInteger(1);
                w.WriteObjectIdentifier("1.2.3.4");
                using (w.PushSequence())
                {
                    using (w.PushSequence())
                    { w.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); }
                    w.WriteOctetString(preImageHash);
                }
                w.WriteInteger(1234567890);
                w.WriteGeneralizedTime(DateTimeOffset.UtcNow);
            }
            tstInfoBytes = w.Encode();
        }

        // Build signedAttrs
        byte[] signedAttrsBytes;
        {
            var w = new AsnWriter(AsnEncodingRules.DER);
            using (w.PushSetOf())
            {
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier("1.2.840.113549.1.9.3");
                    using (w.PushSetOf())
                    { w.WriteObjectIdentifier("1.2.840.113549.1.9.16.1.4"); }
                }
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier("1.2.840.113549.1.9.4");
                    using (w.PushSetOf())
                    { w.WriteOctetString(SHA256.HashData(tstInfoBytes)); }
                }
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier("1.2.840.113549.1.9.16.2.47");
                    using (w.PushSetOf())
                    using (w.PushSequence())
                    using (w.PushSequence())
                    using (w.PushSequence())
                    {
                        w.WriteOctetString(SHA256.HashData(signerCert.RawData));
                    }
                }
            }
            signedAttrsBytes = w.Encode();
        }

        // Sign the attributes
        byte[] attrsForSigning = (byte[])signedAttrsBytes.Clone();
        attrsForSigning[0] = 0x31;
        byte[] signature = signerKey.SignData(attrsForSigning, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        // Build CMS SignedData token
        var cmsWriter = new AsnWriter(AsnEncodingRules.DER);
        using (cmsWriter.PushSequence())
        {
            cmsWriter.WriteObjectIdentifier("1.2.840.113549.1.7.2");
            using (cmsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                using (cmsWriter.PushSequence())
                {
                    cmsWriter.WriteInteger(3);
                    using (cmsWriter.PushSetOf())
                    {
                        using (cmsWriter.PushSequence())
                        { cmsWriter.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); }
                    }
                    using (cmsWriter.PushSequence())
                    {
                        cmsWriter.WriteObjectIdentifier("1.2.840.113549.1.9.16.1.4");
                        using (cmsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                        { cmsWriter.WriteOctetString(tstInfoBytes); }
                    }
                    using (cmsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                    { cmsWriter.WriteEncodedValue(signerCert.RawData); }
                    using (cmsWriter.PushSetOf())
                    {
                        using (cmsWriter.PushSequence())
                        {
                            cmsWriter.WriteInteger(1);
                            using (cmsWriter.PushSequence())
                            {
                                cmsWriter.WriteEncodedValue(signerCert.IssuerName.RawData);
                                cmsWriter.WriteIntegerUnsigned(signerCert.SerialNumberBytes.Span);
                            }
                            using (cmsWriter.PushSequence())
                            { cmsWriter.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); }
                            byte[] signedAttrsCopy = (byte[])signedAttrsBytes.Clone();
                            signedAttrsCopy[0] = 0xA0;
                            cmsWriter.WriteEncodedValue(signedAttrsCopy);
                            using (cmsWriter.PushSequence())
                            {
                                cmsWriter.WriteObjectIdentifier("1.2.840.113549.1.1.11");
                                cmsWriter.WriteNull();
                            }
                            cmsWriter.WriteOctetString(signature);
                        }
                    }
                }
            }
        }
        return cmsWriter.Encode();
    }

    [Fact]
    public async Task SignThenValidate_BasicTimestamped_ReturnsValidTimestamp()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>b-t test</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .SignAsync();

        // Embed a synthetic RFC 3161 timestamp token (B-T)
        byte[] tsXml = EmbedSyntheticTimestamp(signed);

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(tsXml, trustAnchors: [s_cert]);

        string diag = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings);
        result.HasValidSignatureTimeStamp.ShouldBe(true, diag);
        result.DetectedLevel.ShouldBe(AdesBaselineLevel.Timestamped);
    }

    [Fact]
    public async Task SignThenValidate_MalformedLongTermEvidence_ReturnsLtvInvalid()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>b-lt test</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .SignAsync();

        // Inject synthetic LTV data (CertificateValues + RevocationValues)
        byte[] ltvXml = await Task.Run(() =>
        {
            var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
            doc.Load(new MemoryStream(signed));
            var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
            ns.AddNamespace("xades", XadesUris.XadesNamespace);

            var sigEl = doc.SelectSingleNode("//ds:Signature", ns) as System.Xml.XmlElement;
            if (sigEl is null)
            {
                throw new InvalidOperationException("No Signature element");
            }

            var qp = sigEl.SelectSingleNode("ds:Object/xades:QualifyingProperties", ns) as System.Xml.XmlElement;
            if (qp is null)
            {
                throw new InvalidOperationException("No QualifyingProperties");
            }

            var usp = EnsureTestUnsignedSignatureProperties(doc, qp, ns);

            // CertificateValues
            var cv = doc.CreateElement("CertificateValues", XadesUris.XadesNamespace);
            var ec = doc.CreateElement("EncapsulatedX509Certificate", XadesUris.XadesNamespace);
            ec.InnerText = Convert.ToBase64String(s_cert.RawData);
            cv.AppendChild(ec);
            usp.AppendChild(cv);

            // RevocationValues with minimal OCSP
            var rv = doc.CreateElement("RevocationValues", XadesUris.XadesNamespace);
            var ocspVals = doc.CreateElement("OCSPValues", XadesUris.XadesNamespace);
            var o = doc.CreateElement("EncapsulatedOCSPValue", XadesUris.XadesNamespace);
            o.InnerText = Convert.ToBase64String([0x30, 0x00]); // empty DER SEQUENCE
            ocspVals.AppendChild(o);
            rv.AppendChild(ocspVals);
            usp.AppendChild(rv);

            using var ms = new MemoryStream();
            doc.Save(ms);
            return ms.ToArray();
        });

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(ltvXml, trustAnchors: [s_cert]);

        string diag = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings);
        result.IsLtvDataValid.ShouldBe(false, diag);
        result.DetectedLevel.ShouldBe(AdesBaselineLevel.LongTerm);
    }

    [Fact]
    public async Task Validate_ArchiveTimeStampWithWrongPreimage_ReturnsFalse()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>b-lta test</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .SignAsync();

        // Inject LTV data first (same as LongTerm test)
        byte[] ltvXml;
        {
            var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
            doc.Load(new MemoryStream(signed));
            var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
            ns.AddNamespace("xades", XadesUris.XadesNamespace);

            var sigEl = doc.SelectSingleNode("//ds:Signature", ns) as System.Xml.XmlElement;
            if (sigEl is null)
            {
                throw new InvalidOperationException("No Signature element");
            }

            var qp = sigEl.SelectSingleNode("ds:Object/xades:QualifyingProperties", ns) as System.Xml.XmlElement;
            if (qp is null)
            {
                throw new InvalidOperationException("No QualifyingProperties");
            }

            var usp = EnsureTestUnsignedSignatureProperties(doc, qp, ns);

            var cv = doc.CreateElement("CertificateValues", XadesUris.XadesNamespace);
            var ec = doc.CreateElement("EncapsulatedX509Certificate", XadesUris.XadesNamespace);
            ec.InnerText = Convert.ToBase64String(s_cert.RawData);
            cv.AppendChild(ec);
            usp.AppendChild(cv);

            var rv = doc.CreateElement("RevocationValues", XadesUris.XadesNamespace);
            var ocspVals = doc.CreateElement("OCSPValues", XadesUris.XadesNamespace);
            var o = doc.CreateElement("EncapsulatedOCSPValue", XadesUris.XadesNamespace);
            o.InnerText = Convert.ToBase64String([0x30, 0x00]);
            ocspVals.AppendChild(o);
            rv.AppendChild(ocspVals);
            usp.AppendChild(rv);

            using var ms = new MemoryStream();
            doc.Save(ms);
            ltvXml = ms.ToArray();
        }

        // Extract SignatureValue for the archive timestamp messageImprint
        var parseDoc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        parseDoc.Load(new MemoryStream(ltvXml));
        var parseNs = new System.Xml.XmlNamespaceManager(parseDoc.NameTable);
        parseNs.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
        parseNs.AddNamespace("xades", XadesUris.XadesNamespace);
        parseNs.AddNamespace("xades141", XadesUris.Xades141Namespace);

        var sigValEl = parseDoc.SelectSingleNode("//ds:Signature/ds:SignatureValue", parseNs) as System.Xml.XmlElement;
        if (sigValEl is null)
        {
            throw new InvalidOperationException("No SignatureValue");
        }

        byte[] sigValueBytes = Convert.FromBase64String(sigValEl.InnerText.Trim());
        byte[] preImageHash = SHA256.HashData(sigValueBytes);

        // Build synthetic archive timestamp token
        byte[] archiveToken = BuildSyntheticTsaToken(s_tsaKey, s_tsaCert, preImageHash);

        // Embed archive timestamp using xades141 namespace
        var sigEl2 = parseDoc.SelectSingleNode("//ds:Signature", parseNs) as System.Xml.XmlElement;
        if (sigEl2 is null)
        {
            throw new InvalidOperationException("No Signature element");
        }

        var qp2 = sigEl2.SelectSingleNode("ds:Object/xades:QualifyingProperties", parseNs) as System.Xml.XmlElement;
        if (qp2 is null)
        {
            throw new InvalidOperationException("No QualifyingProperties");
        }

        var usp2 = EnsureTestUnsignedSignatureProperties(parseDoc, qp2, parseNs);

        var ats = parseDoc.CreateElement("ArchiveTimeStamp", XadesUris.Xades141Namespace);
        ats.SetAttribute("Id", "ATS-test");
        var encAts = parseDoc.CreateElement("EncapsulatedTimeStamp", XadesUris.Xades141Namespace);
        encAts.InnerText = Convert.ToBase64String(archiveToken);
        ats.AppendChild(encAts);
        usp2.AppendChild(ats);

        using var ms2 = new MemoryStream();
        parseDoc.Save(ms2);
        byte[] ltaXml = ms2.ToArray();

        // Validate
        var validator = new XadesSignatureValidator();
        var result = validator.Validate(ltaXml, trustAnchors: [s_cert]);

        string diag = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings);
        result.HasValidArchiveTimeStamp.ShouldBe(false, diag);
        result.DetectedLevel.ShouldBe(AdesBaselineLevel.Archive);
        result.IsSignatureValid.ShouldBeTrue(diag);
        result.IsIntegrityValid.ShouldBeTrue(diag);
    }

    [Fact]
    public async Task ArchiveTimeStampInput_ReferenceCanonicalizationWithComments_IsHonored()
    {
        byte[] signed = await XadesSigner.Document(
                System.Text.Encoding.UTF8.GetBytes("<doc><!--covered only by reference C14N--><item>value</item></doc>"))
            .WithCertificate(s_cert)
            .SignAsync();
        byte[] archiveReady = XadesSignatureBuilder.EmbedArchiveTimeStamp(signed, [0x01]);

        byte[] defaultInput = XadesSignatureBuilder.CreateArchiveTimeStampInput(archiveReady);

        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(archiveReady));
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("ds", XmlDSigUrls.DsNamespace);
        var reference = doc.SelectSingleNode("//ds:Signature/ds:SignedInfo/ds:Reference", ns) as System.Xml.XmlElement;
        if (reference is null)
        {
            throw new InvalidOperationException("SignedInfo reference not found.");
        }

        var transforms = reference.SelectSingleNode("ds:Transforms", ns) as System.Xml.XmlElement;
        if (transforms is null)
        {
            transforms = doc.CreateElement("Transforms", XmlDSigUrls.DsNamespace);
            reference.PrependChild(transforms);
        }

        System.Xml.XmlElement? canonicalization = null;
        foreach (System.Xml.XmlElement transform in transforms.ChildNodes.OfType<System.Xml.XmlElement>())
        {
            if (transform.GetAttribute("Algorithm") is XmlDSigUrls.ExcC14N or
                XmlDSigUrls.ExcC14NWithComments or XmlDSigUrls.C14N or XmlDSigUrls.C14NWithComments)
            {
                canonicalization = transform;
                break;
            }
        }

        canonicalization ??= doc.CreateElement("Transform", XmlDSigUrls.DsNamespace);
        canonicalization.SetAttribute("Algorithm", XmlDSigUrls.C14NWithComments);
        if (canonicalization.ParentNode is null)
        {
            transforms.AppendChild(canonicalization);
        }
        using var output = new MemoryStream();
        doc.Save(output);

        byte[] referenceC14NInput = XadesSignatureBuilder.CreateArchiveTimeStampInput(output.ToArray());

        referenceC14NInput.ShouldNotBe(defaultInput);
    }

    [Fact]
    public async Task ArchiveTimeStampInput_MultipleSignatures_UsesExplicitTargetSignature()
    {
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes("<doc>multi-signature</doc>"))
            .WithCertificate(s_cert)
            .SignAsync();
        byte[] archiveReady = XadesSignatureBuilder.EmbedArchiveTimeStamp(signed, [0x01]);

        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(archiveReady));
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("ds", XmlDSigUrls.DsNamespace);
        var signature = doc.SelectSingleNode("//ds:Signature", ns) as System.Xml.XmlElement;
        if (signature is null)
        {
            throw new InvalidOperationException("Signature element not found.");
        }

        string signatureId = signature.GetAttribute("Id");
        var secondSignature = (System.Xml.XmlElement)signature.CloneNode(deep: true);
        secondSignature.SetAttribute("Id", signatureId + "-second");
        doc.DocumentElement!.AppendChild(secondSignature);
        using var output = new MemoryStream();
        doc.Save(output);
        byte[] multiSignatureXml = output.ToArray();

        Should.Throw<NotSupportedException>(() => XadesSignatureBuilder.CreateArchiveTimeStampInput(multiSignatureXml));
        byte[] targetInput = XadesSignatureBuilder.CreateArchiveTimeStampInput(
            multiSignatureXml,
            signatureId: signatureId);

        targetInput.ShouldNotBeEmpty();
    }

    [Fact]
    public async Task SignatureTimeStamp_MultipleSignatures_UsesExplicitTargetSignature()
    {
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes("<doc>multi timestamp</doc>"))
            .WithCertificate(s_cert)
            .SignAsync();
        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(signed));
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("ds", XmlDSigUrls.DsNamespace);
        var signature = doc.SelectSingleNode("//ds:Signature", ns) as System.Xml.XmlElement;
        if (signature is null)
        {
            throw new InvalidOperationException("Signature element not found.");
        }

        string signatureId = signature.GetAttribute("Id");
        var secondSignature = (System.Xml.XmlElement)signature.CloneNode(deep: true);
        secondSignature.SetAttribute("Id", signatureId + "-second");
        doc.DocumentElement!.AppendChild(secondSignature);
        using var output = new MemoryStream();
        doc.Save(output);
        byte[] multiSignatureXml = output.ToArray();

        Should.Throw<NotSupportedException>(() => XadesSignatureBuilder.CreateSignatureTimeStampInput(multiSignatureXml));
        byte[] input = XadesSignatureBuilder.CreateSignatureTimeStampInput(multiSignatureXml, signatureId);
        byte[] timestamped = XadesSignatureBuilder.EmbedSignatureTimeStamp(multiSignatureXml, [0x01, 0x02], signatureId);

        XadesSignatureBuilder.ExtractSignatureTimeStamp(timestamped, signatureId).ShouldBe([0x01, 0x02]);
        input.ShouldNotBeEmpty();
    }

    [Fact]
    public async Task EmbedLtvData_CrlsAndOcspResponses_FollowTheSchemaOrder()
    {
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes("<doc>ltv order</doc>"))
            .WithCertificate(s_cert)
            .SignAsync();

        byte[] withLtv = XadesSignatureBuilder.EmbedLtvData(signed, new LtvEvidence([s_cert.RawData], OcspResponses: [[0x30, 0x00]], Crls: [[0x30, 0x00]]));

        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(withLtv));
        var signature = (System.Xml.XmlElement)doc.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0]!;
        SimpleSign.XAdES.Internal.XmlSchemas.Validate(signature).ShouldBeEmpty();
    }

    [Fact]
    public async Task HasLtvData_RequiresEveryCollectedCertificateAndRevocationObject()
    {
        using var pki = new SyntheticPki();
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes("<doc>ltv inspection</doc>"))
            .WithCertificate(s_cert)
            .SignAsync();
        var evidence = new LtvEvidence(
            CertificateRawData: [s_cert.RawData, pki.Leaf.RawData, pki.IntermediateCa.RawData, pki.RootCa.RawData],
            OcspResponses: [],
            Crls: [pki.BuildLeafCrl(), pki.BuildIntermediateCrl()],
            CertificateEvidence:
            [
                new LtvEvidenceItem("signer", true) { RevocationEvidenceKind = LtvEvidenceKind.NotRequired },
                new LtvEvidenceItem("leaf", true) { RevocationEvidenceKind = LtvEvidenceKind.Crl },
                new LtvEvidenceItem("intermediate", true) { RevocationEvidenceKind = LtvEvidenceKind.Crl },
            ]);
        byte[] withLtv = XadesSignatureBuilder.EmbedLtvData(signed, evidence);

        XadesSignatureBuilder.HasLtvData(withLtv, evidence).ShouldBeTrue();

        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(withLtv));
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("xades", XadesUris.XadesNamespace);
        var crl = doc.SelectSingleNode("//xades:EncapsulatedCRLValue", ns);
        if (crl?.ParentNode is null)
        {
            throw new InvalidOperationException("Embedded CRL not found.");
        }

        crl.ParentNode.RemoveChild(crl);
        using var output = new MemoryStream();
        doc.Save(output);

        XadesSignatureBuilder.HasLtvData(output.ToArray(), evidence).ShouldBeFalse();
        XadesSignatureBuilder.HasLtvData("<not-xml"u8.ToArray(), evidence).ShouldBeFalse();
    }

    [Fact]
    public async Task ArchiveTimeStampInput_DistributedProperties_UsesIncludesInDeclaredOrderAndExcludesComments()
    {
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes("<doc>distributed archive</doc>"))
            .WithCertificate(s_cert)
            .SignAsync();
        byte[] archiveReady = XadesSignatureBuilder.EmbedArchiveTimeStamp(signed, [0x01]);

        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(archiveReady));
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("ds", XmlDSigUrls.DsNamespace);
        ns.AddNamespace("xades", XadesUris.XadesNamespace);
        ns.AddNamespace("xades141", XadesUris.Xades141Namespace);
        var signature = doc.SelectSingleNode("//ds:Signature", ns) as System.Xml.XmlElement;
        var archive = doc.SelectSingleNode("//xades141:ArchiveTimeStamp", ns) as System.Xml.XmlElement;
        if (signature is null || archive is null)
        {
            throw new InvalidOperationException("Archive signature elements not found.");
        }

        var distributedObject = doc.CreateElement("Object", XmlDSigUrls.DsNamespace);
        var distributedQualifyingProperties = doc.CreateElement("QualifyingProperties", XadesUris.XadesNamespace);
        var distributedUnsignedProperties = doc.CreateElement("UnsignedProperties", XadesUris.XadesNamespace);
        var distributedSignatureProperties = doc.CreateElement("UnsignedSignatureProperties", XadesUris.XadesNamespace);
        var firstProperty = doc.CreateElement("CertificateValues", XadesUris.XadesNamespace);
        firstProperty.SetAttribute("Id", "distributed-first");
        firstProperty.AppendChild(doc.CreateComment("comments must not affect distributed archive input"));
        firstProperty.AppendChild(doc.CreateTextNode("first"));
        var secondProperty = doc.CreateElement("RevocationValues", XadesUris.XadesNamespace);
        secondProperty.SetAttribute("Id", "distributed-second");
        secondProperty.InnerText = "second";
        distributedSignatureProperties.AppendChild(firstProperty);
        distributedSignatureProperties.AppendChild(secondProperty);
        distributedUnsignedProperties.AppendChild(distributedSignatureProperties);
        distributedQualifyingProperties.AppendChild(distributedUnsignedProperties);
        distributedObject.AppendChild(distributedQualifyingProperties);
        signature.AppendChild(distributedObject);

        var firstInclude = doc.CreateElement("Include", XadesUris.XadesNamespace);
        firstInclude.SetAttribute("URI", "#distributed-first");
        var secondInclude = doc.CreateElement("Include", XadesUris.XadesNamespace);
        secondInclude.SetAttribute("URI", "#distributed-second");
        archive.PrependChild(secondInclude);
        archive.PrependChild(firstInclude);

        using var withComment = new MemoryStream();
        doc.Save(withComment);
        byte[] inputWithComment = XadesSignatureBuilder.CreateArchiveTimeStampInput(withComment.ToArray());

        firstProperty.RemoveChild(firstProperty.FirstChild!);
        using var withoutComment = new MemoryStream();
        doc.Save(withoutComment);
        byte[] inputWithoutComment = XadesSignatureBuilder.CreateArchiveTimeStampInput(withoutComment.ToArray());
        inputWithComment.ShouldBe(inputWithoutComment);

        archive.RemoveChild(firstInclude);
        archive.RemoveChild(secondInclude);
        archive.PrependChild(firstInclude);
        archive.PrependChild(secondInclude);
        using var reversed = new MemoryStream();
        doc.Save(reversed);
        byte[] reversedInput = XadesSignatureBuilder.CreateArchiveTimeStampInput(reversed.ToArray());
        reversedInput.ShouldNotBe(inputWithoutComment);
    }

    [Fact]
    public async Task ArchiveTimeStampInput_DistributedProperties_RejectsExternalIncludes()
    {
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes("<doc>external include</doc>"))
            .WithCertificate(s_cert)
            .SignAsync();
        byte[] archiveReady = XadesSignatureBuilder.EmbedArchiveTimeStamp(signed, [0x01]);

        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(archiveReady));
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("xades", XadesUris.XadesNamespace);
        ns.AddNamespace("xades141", XadesUris.Xades141Namespace);
        var archive = doc.SelectSingleNode("//xades141:ArchiveTimeStamp", ns) as System.Xml.XmlElement;
        if (archive is null)
        {
            throw new InvalidOperationException("ArchiveTimeStamp not found.");
        }

        var include = doc.CreateElement("Include", XadesUris.XadesNamespace);
        include.SetAttribute("URI", "https://example.test/properties.xml#validation-values");
        archive.PrependChild(include);
        using var output = new MemoryStream();
        doc.Save(output);

        Should.Throw<NotSupportedException>(() => XadesSignatureBuilder.CreateArchiveTimeStampInput(output.ToArray()));
    }

    [Fact]
    public async Task ArchiveTimeStampInput_PrecedingCounterSignature_IsCovered()
    {
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes("<doc>counter signature</doc>"))
            .WithCertificate(s_cert)
            .SignAsync();
        byte[] archiveReady = XadesSignatureBuilder.EmbedArchiveTimeStamp(signed, [0x01]);

        var doc = new System.Xml.XmlDocument { PreserveWhitespace = true };
        doc.Load(new MemoryStream(archiveReady));
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("ds", XmlDSigUrls.DsNamespace);
        ns.AddNamespace("xades", XadesUris.XadesNamespace);
        ns.AddNamespace("xades141", XadesUris.Xades141Namespace);
        var signature = doc.SelectSingleNode("//ds:Signature", ns) as System.Xml.XmlElement;
        var archive = doc.SelectSingleNode("//xades141:ArchiveTimeStamp", ns) as System.Xml.XmlElement;
        if (signature is null || archive?.ParentNode is not System.Xml.XmlElement unsignedProperties)
        {
            throw new InvalidOperationException("Archive signature elements not found.");
        }

        var counterSignature = doc.CreateElement("CounterSignature", XadesUris.XadesNamespace);
        var nestedSignature = doc.CreateElement("Signature", XmlDSigUrls.DsNamespace);
        nestedSignature.SetAttribute("Id", "counter-signature");
        var nestedSignatureValue = doc.CreateElement("SignatureValue", XmlDSigUrls.DsNamespace);
        nestedSignatureValue.InnerText = Convert.ToBase64String([0x01, 0x02, 0x03]);
        nestedSignature.AppendChild(nestedSignatureValue);
        counterSignature.AppendChild(nestedSignature);
        unsignedProperties.InsertBefore(counterSignature, archive);

        using var first = new MemoryStream();
        doc.Save(first);
        byte[] firstInput = XadesSignatureBuilder.CreateArchiveTimeStampInput(
            first.ToArray(),
            signatureId: signature.GetAttribute("Id"));

        nestedSignatureValue.InnerText = Convert.ToBase64String([0x04, 0x05, 0x06]);
        using var second = new MemoryStream();
        doc.Save(second);
        byte[] secondInput = XadesSignatureBuilder.CreateArchiveTimeStampInput(
            second.ToArray(),
            signatureId: signature.GetAttribute("Id"));

        firstInput.ShouldNotBe(secondInput);
    }

    [Fact]
    public async Task SignWithDetailsAsync_ReturnsCorrectLevelFlags()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>flags test</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        // B-B
        var bbResult = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithLevel(AdesBaselineProfile.Basic())
            .SignWithDetailsAsync();

        bbResult.HasSignatureTimestamp.ShouldBeFalse();
        bbResult.HasLongTermValidationMaterial.ShouldBeFalse();
        bbResult.HasArchiveTimestamp.ShouldBeFalse();
        bbResult.RequestedLevel.ShouldBe(AdesBaselineLevel.Basic);
        bbResult.AchievedLevel.ShouldBe(AdesBaselineLevel.Basic);

        // Basic (no explicit level)
        var defaultResult = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .SignWithDetailsAsync();

        defaultResult.HasSignatureTimestamp.ShouldBeFalse();
        defaultResult.HasLongTermValidationMaterial.ShouldBeFalse();
        defaultResult.HasArchiveTimestamp.ShouldBeFalse();
        defaultResult.RequestedLevel.ShouldBe(AdesBaselineLevel.Basic);
        defaultResult.AchievedLevel.ShouldBe(AdesBaselineLevel.Basic);
    }

    [Fact]
    public async Task SignThenValidate_EcdsaSha256_RoundTripValid()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>ecdsa test</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_ecdsaCert)
            .SignAsync();

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(signed, trustAnchors: [s_ecdsaCert]);

        string diag = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings);
        Assert.True(result.IsValid, diag);
        Assert.NotNull(result.SignerCertificate);
        Assert.Equal(s_ecdsaCert.Thumbprint, result.SignerCertificate.Thumbprint);
    }

    [Fact]
    public async Task SignThenValidate_RsaPssSha256_RoundTripValid()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>rsa-pss test</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_rsaPssCert)
            .SignAsync();

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(signed, trustAnchors: [s_rsaPssCert]);

        string diag = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings);
        Assert.True(result.IsValid, diag);
        Assert.NotNull(result.SignerCertificate);
        Assert.Equal(s_rsaPssCert.Thumbprint, result.SignerCertificate.Thumbprint);
    }

    [Fact]
    public async Task SignThenValidate_ExternalSigner_RoundTripValid()
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>external</doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithExternalSigner(s_cert, new DelegatingExternalSigner(
                async data =>
                {
                    using var rsa = s_cert.GetRSAPrivateKey()!;
                    return await Task.FromResult(rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
                }))
            .WithSignatureAlgorithm("1.2.840.113549.1.1.11")
            .SignAsync();

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(signed, trustAnchors: [s_cert]);

        string diag = "Errors: " + string.Join("; ", result.Errors) +
                       " | Warnings: " + string.Join("; ", result.Warnings);
        Assert.True(result.IsValid, diag);
        Assert.NotNull(result.SignerCertificate);
        Assert.Equal(s_cert.Thumbprint, result.SignerCertificate.Thumbprint);
    }

    // ===== Batch 1: Error path / argument validation tests =====

    [Fact]
    public void XadesSigner_Document_NullData_Throws() =>
        Should.Throw<ArgumentNullException>(() => XadesSigner.Document(null!));

    [Fact]
    public async Task XadesSigner_SignAsync_CertWithoutPrivateKey_Throws()
    {
        string xml = "<?xml version=\"1.0\"?><doc>no key</doc>";
        var ex = await Should.ThrowAsync<SigningException>(() =>
            XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
                .WithCertificate(s_certNoKey)
                .SignAsync());
        ex.Reason.ShouldBe(SigningErrorReason.PrivateKeyMissing);
    }

    [Theory]
    [InlineData("<doc><unclosed></doc>")]
    [InlineData("not xml at all")]
    [InlineData("<?xml version=\"1.0\"?><a></b>")]
    public async Task SignAsync_MalformedXml_ThrowsArgumentException(string xml)
    {
        var ex = await Should.ThrowAsync<ArgumentException>(() =>
            XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
                .WithCertificate(s_cert)
                .SignAsync());
        ex.ParamName.ShouldBe("xmlData");
        ex.InnerException.ShouldBeOfType<System.Xml.XmlException>();
    }

    [Fact]
    public async Task Builder_WithFormDetached_WithoutDataUri_Throws()
    {
        string xml = "<?xml version=\"1.0\"?><doc>detached</doc>";
        await Should.ThrowAsync<ArgumentException>(() =>
            XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
                .WithCertificate(s_cert)
                .WithForm(XadesForm.Detached)
                .SignAsync());
    }

    [Fact]
    public async Task Builder_WithFormDetached_ProducesValidSignature()
    {
        string xml = "<?xml version=\"1.0\"?><root><data>detached content</data></root>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithForm(XadesForm.Detached)
            .WithDataUri("document.xml")
            .SignAsync();

        signed.ShouldNotBeNull();
        signed.Length.ShouldBeGreaterThan(0);

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(signed, originalData: xmlBytes, trustAnchors: [s_cert]);

        result.IsSignatureValid.ShouldBeTrue();
        result.IsIntegrityValid.ShouldBeTrue();
        result.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task Builder_WithFormEnveloping_ProducesValidSignature()
    {
        string xml = "<?xml version=\"1.0\"?><root><data>enveloping content</data></root>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithForm(XadesForm.Enveloping)
            .SignAsync();

        signed.ShouldNotBeNull();
        signed.Length.ShouldBeGreaterThan(0);

        var validator = new XadesSignatureValidator();
        var result = validator.Validate(signed, trustAnchors: [s_cert]);

        result.IsSignatureValid.ShouldBeTrue();
        result.IsIntegrityValid.ShouldBeTrue();
        result.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task Builder_SignWithDetails_NoCertificate_Throws()
    {
        string xml = "<?xml version=\"1.0\"?><doc>no cert</doc>";
        var ex = await Should.ThrowAsync<SigningException>(() =>
            XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml)).SignAsync());
        ex.Reason.ShouldBe(SigningErrorReason.CredentialMissing);
    }

    [Fact]
    public async Task Builder_WithExternalSigner_NullCallback_Throws()
    {
        string xml = "<?xml version=\"1.0\"?><doc>null cb</doc>";
        Should.Throw<ArgumentNullException>(() =>
            XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
                .WithExternalSigner(s_cert, null!));
    }

    [Fact]
    public void Builder_WithSignatureAlgorithm_EmptyOid_Throws()
    {
        string xml = "<?xml version=\"1.0\"?><doc>empty oid</doc>";
        Should.Throw<ArgumentException>(() =>
            XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
                .WithSignatureAlgorithm(""));
    }

    [Fact]
    public async Task Builder_ExternalSigner_ReturnsNull_Throws()
    {
        string xml = "<?xml version=\"1.0\"?><doc>null sig</doc>";
        var ex = await Should.ThrowAsync<SigningException>(() =>
            XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
                .WithExternalSigner(s_cert, new DelegatingExternalSigner(_ => Task.FromResult<byte[]>(null!)))
                .WithSignatureAlgorithm("1.2.840.113549.1.1.11")
                .SignAsync());
        ex.Reason.ShouldBe(SigningErrorReason.ExternalSignerReturnedEmpty);
    }

    [Fact]
    public void TimestampOptions_NullEndpoint_Throws()
    {
        Should.Throw<ArgumentNullException>(() =>
            new TimestampOptions(null!));
    }

    [Fact]
    public void TimestampOptions_RelativeEndpoint_Throws()
    {
        Should.Throw<ArgumentException>(() =>
            new TimestampOptions(new Uri("tsa", UriKind.Relative)));
    }

    [Fact]
    public void Builder_WithSignerRoles_Null_Throws()
    {
        Should.Throw<ArgumentNullException>(() =>
            XadesSigner.Document([]).WithSignerRoles(null!));
    }

    [Fact]
    public void Builder_WithSignerRole_Null_Throws()
    {
        Should.Throw<ArgumentException>(() =>
            XadesSigner.Document([]).WithSignerRole(null!));
    }

    [Fact]
    public void Builder_WithSignerRole_Empty_Throws()
    {
        Should.Throw<ArgumentException>(() =>
            XadesSigner.Document([]).WithSignerRole(""));
    }

    [Fact]
    public void Builder_WithDataObjectFormat_Null_Throws()
    {
        Should.Throw<ArgumentNullException>(() =>
            XadesSigner.Document([]).WithDataObjectFormat(null!));
    }

    [Fact]
    public void Builder_WithLogger_Null_Throws()
    {
        Should.Throw<ArgumentNullException>(() =>
            XadesSigner.Document([]).WithLogger(null!));
    }

    [Fact]
    public void Builder_WithHttpClientProvider_Null_Throws()
    {
        Should.Throw<ArgumentNullException>(() =>
            XadesSigner.Document([]).WithHttpClientProvider(null!));
    }

    [Fact]
    public void Profile_LongTerm_NullValidationOptions_Throws()
    {
        Should.Throw<ArgumentNullException>(() =>
            AdesBaselineProfile.LongTerm(
                new TimestampOptions(new Uri("https://tsa.example.com")),
                null!));
    }

    [Fact]
    public void Builder_WithSignaturePolicy_NullOid_Throws()
    {
        Should.Throw<ArgumentException>(() =>
            XadesSigner.Document([]).WithSignaturePolicy(null!));
    }

    [Fact]
    public void Builder_WithCertificate_Null_Throws()
    {
        Should.Throw<ArgumentNullException>(() =>
            XadesSigner.Document([]).WithCertificate(null!));
    }

    // ===== Batch 3: Algorithm variant tests =====

    [Fact]
    public async Task SignThenValidate_EcdsaSha384_RoundTripValid()
    {
        string xml = "<?xml version=\"1.0\"?><doc>ecdsa384</doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_ecdsaCert)
            .WithHashAlgorithm(HashAlgorithmName.SHA384)
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_ecdsaCert]);
        Assert.True(result.IsValid, "Errors: " + string.Join("; ", result.Errors));
    }

    [Fact]
    public async Task SignThenValidate_EcdsaSha512_RoundTripValid()
    {
        string xml = "<?xml version=\"1.0\"?><doc>ecdsa512</doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_ecdsaCert)
            .WithHashAlgorithm(HashAlgorithmName.SHA512)
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_ecdsaCert]);
        Assert.True(result.IsValid, "Errors: " + string.Join("; ", result.Errors));
    }

    [Fact]
    public async Task SignThenValidate_RsaPssSha384_RoundTripValid()
    {
        string xml = "<?xml version=\"1.0\"?><doc>pss384</doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_rsaPssCert)
            .WithHashAlgorithm(HashAlgorithmName.SHA384)
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_rsaPssCert]);
        Assert.True(result.IsValid, "Errors: " + string.Join("; ", result.Errors));
    }

    [Fact]
    public async Task SignThenValidate_RsaPssSha512_RoundTripValid()
    {
        string xml = "<?xml version=\"1.0\"?><doc>pss512</doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_rsaPssCert)
            .WithHashAlgorithm(HashAlgorithmName.SHA512)
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_rsaPssCert]);
        Assert.True(result.IsValid, "Errors: " + string.Join("; ", result.Errors));
    }

    [Fact]
    public async Task SignAsync_WithAllCommitmentTypes_IncludeCorrectOids()
    {
        string xml = "<?xml version=\"1.0\"?><doc>commitments</doc>";
        var types = new (CommitmentType Type, string Oid)[]
        {
            (CommitmentType.ProofOfOrigin, Oids.ProofOfOrigin),
            (CommitmentType.ProofOfReceipt, Oids.ProofOfReceipt),
            (CommitmentType.ProofOfDelivery, Oids.ProofOfDelivery),
            (CommitmentType.ProofOfSender, Oids.ProofOfSender),
            (CommitmentType.ProofOfApproval, Oids.ProofOfApproval),
            (CommitmentType.ProofOfCreation, Oids.ProofOfCreation),
        };

        foreach (var (type, oid) in types)
        {
            byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
                .WithCertificate(s_cert)
                .WithCommitmentType(type)
                .SignAsync();

            string text = System.Text.Encoding.UTF8.GetString(signed);
            Assert.Contains(oid, text);
        }
    }

    [Fact]
    public async Task SignAsync_WithExtraCertificates_IncludesInKeyInfo()
    {
        using RSA extraKey = RSA.Create(2048);
        var extraCert = TestCertificateFactory.CreateSelfSignedCert("CN=Extra Cert, O=Tests");
        string xml = "<?xml version=\"1.0\"?><doc>extra certs</doc>";

        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_cert, [extraCert])
            .SignAsync();

        string text = System.Text.Encoding.UTF8.GetString(signed);
        text.ShouldContain(Convert.ToBase64String(extraCert.RawData));
    }

    // ===== Batch 4: Validation edge cases =====

    [Fact]
    public async Task Validate_DigestMismatch_ReturnsFalse()
    {
        string xml = "<?xml version=\"1.0\"?><doc>original</doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_cert)
            .SignAsync();

        // Tamper the document content (not the signature) so reference digest won't match
        string text = System.Text.Encoding.UTF8.GetString(signed);
        text = text.Replace(">original<", ">tampered<");
        byte[] tampered = System.Text.Encoding.UTF8.GetBytes(text);

        var result = new XadesSignatureValidator().Validate(tampered, trustAnchors: [s_cert]);
        Assert.False(result.IsValid);
    }

    [Fact]
    public async Task Validate_SignatureValueMissing_ReturnsFalse()
    {
        string xml = "<?xml version=\"1.0\"?><doc>no sigval</doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_cert)
            .SignAsync();

        // Remove SignatureValue element
        string text = System.Text.Encoding.UTF8.GetString(signed);
        var doc = new System.Xml.XmlDocument();
        doc.LoadXml(text);
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
        var sigVal = doc.SelectSingleNode("//ds:Signature/ds:SignatureValue", ns);
        sigVal?.ParentNode?.RemoveChild(sigVal);

        using var ms = new MemoryStream();
        doc.Save(ms);
        var result = new XadesSignatureValidator().Validate(ms.ToArray(), trustAnchors: [s_cert]);
        Assert.False(result.IsValid);
    }

    [Fact]
    public async Task Validate_SignedInfoMissingSignatureMethod_ReturnsFalse()
    {
        string xml = "<?xml version=\"1.0\"?><doc>no sigmethod</doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_cert)
            .SignAsync();

        string text = System.Text.Encoding.UTF8.GetString(signed);
        var doc = new System.Xml.XmlDocument();
        doc.LoadXml(text);
        var ns = new System.Xml.XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
        var sigMethod = doc.SelectSingleNode("//ds:Signature/ds:SignedInfo/ds:SignatureMethod", ns);
        sigMethod?.ParentNode?.RemoveChild(sigMethod);

        using var ms = new MemoryStream();
        doc.Save(ms);
        var result = new XadesSignatureValidator().Validate(ms.ToArray(), trustAnchors: [s_cert]);
        Assert.False(result.IsValid);
    }

    [Fact]
    public async Task Validate_WrongTrustAnchor_ChainFails()
    {
        using RSA otherKey = RSA.Create(2048);
        var otherCert = TestCertificateFactory.CreateSelfSignedCert("CN=Other, O=Tests");
        string xml = "<?xml version=\"1.0\"?><doc>wrong anchor</doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_cert)
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [otherCert]);
        Assert.False(result.IsCertificateChainValid);
    }

    [Fact]
    public async Task Validate_QualifyingPropertiesTargetMismatch_Warns()
    {
        string xml = "<?xml version=\"1.0\"?><doc>qp mismatch</doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_cert)
            .SignAsync();

        string text = System.Text.Encoding.UTF8.GetString(signed);
        text = text.Replace("Target=\"#", "Target=\"#wrong-");

        var result = new XadesSignatureValidator().Validate(System.Text.Encoding.UTF8.GetBytes(text), trustAnchors: [s_cert]);
        Assert.Contains(result.Warnings, w => w.Contains("Target") && w.Contains("does not match"));
    }

    [Fact]
    public async Task Validate_SignedPropertiesReferenceTypeMissing_Warns()
    {
        string xml = "<?xml version=\"1.0\"?><doc>missing type</doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_cert)
            .SignAsync();

        string text = System.Text.Encoding.UTF8.GetString(signed);
        text = text.Replace("Type=\"http://uri.etsi.org/01903#SignedProperties\"", "");

        var result = new XadesSignatureValidator().Validate(System.Text.Encoding.UTF8.GetBytes(text), trustAnchors: [s_cert]);
        Assert.Contains(result.Warnings, w => w.Contains("Type") && w.Contains("SignedProperties"));
    }

    [Fact]
    public void Validate_NoXadesSignedProperties_Warns()
    {
        // Plain XMLDSig without any XAdES properties
        string xml = "<?xml version=\"1.0\"?><doc><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo><CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><Reference URI=\"\"><Transforms><Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></Transforms><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><DigestValue>dGVzdA==</DigestValue></Reference></SignedInfo><SignatureValue>dGVzdA==</SignatureValue></Signature></doc>";

        var result = new XadesSignatureValidator().Validate(System.Text.Encoding.UTF8.GetBytes(xml));
        Assert.Contains(result.Warnings, w => w.Contains("no XAdES") || w.Contains("SignedProperties"));
        Assert.False(result.IsValid);
    }

    [Fact]
    public async Task SignAsync_DetachedForm_ProducesValidSignature()
    {
        string xml = "<?xml version=\"1.0\"?><doc><item>data</item></doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithForm(XadesForm.Detached)
            .WithDataUri("document.xml")
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_cert], originalData: xmlBytes);
        result.IsSignatureValid.ShouldBeTrue();
        result.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task SignAsync_DetachedForm_UsesXmlDsigOrderAndRfc5035IssuerSerial()
    {
        string xml = "<?xml version=\"1.0\"?><doc><item>data</item></doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_cert)
            .WithForm(XadesForm.Detached)
            .WithDataUri("document.xml")
            .SignAsync();

        var doc = new System.Xml.XmlDocument();
        doc.Load(new MemoryStream(signed));
        var namespaces = new System.Xml.XmlNamespaceManager(doc.NameTable);
        namespaces.AddNamespace("xades", XadesUris.XadesNamespace);

        doc.DocumentElement!.ChildNodes
            .OfType<System.Xml.XmlElement>()
            .Select(element => element.LocalName)
            .ShouldBe(["SignedInfo", "SignatureValue", "KeyInfo", "Object"]);

        var issuerSerial = doc.SelectSingleNode(
            "//xades:SigningCertificateV2/xades:Cert/xades:IssuerSerialV2", namespaces)!;
        var reader = new AsnReader(Convert.FromBase64String(issuerSerial.InnerText), AsnEncodingRules.DER);
        var issuerAndSerial = reader.ReadSequence();
        var generalNames = issuerAndSerial.ReadSequence();
        generalNames.ReadEncodedValue().Span[0].ShouldBe((byte)0xA4);
        generalNames.ThrowIfNotEmpty();
        issuerAndSerial.ReadIntegerBytes();
        issuerAndSerial.ThrowIfNotEmpty();
        reader.ThrowIfNotEmpty();
    }

    [Fact]
    public async Task SignAsync_EnvelopedForm_ExcludesAllSignaturesFromDocumentReference()
    {
        string xml = "<?xml version=\"1.0\"?><doc><item>data</item></doc>";
        byte[] signed = await XadesSigner.Document(System.Text.Encoding.UTF8.GetBytes(xml))
            .WithCertificate(s_cert)
            .SignAsync();

        var doc = new System.Xml.XmlDocument();
        doc.Load(new MemoryStream(signed));
        var namespaces = new System.Xml.XmlNamespaceManager(doc.NameTable);
        namespaces.AddNamespace("ds", XmlDSigUrls.DsNamespace);

        var xpath = doc.SelectSingleNode(
            $"//ds:Reference[@URI='']/ds:Transforms/ds:Transform[@Algorithm='{XmlDSigUrls.XPathTransform}']/ds:XPath",
            namespaces);
        xpath.ShouldNotBeNull();
        xpath!.InnerText.ShouldBe("not(ancestor-or-self::ds:Signature)");
    }

    [Fact]
    public async Task SignAsync_EnvelopingForm_ProducesValidSignature()
    {
        string xml = "<?xml version=\"1.0\"?><doc><item>data</item></doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithForm(XadesForm.Enveloping)
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_cert]);
        result.IsSignatureValid.ShouldBeTrue();
        result.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task Validate_DetachedForm_WithoutOriginalData_Fails()
    {
        string xml = "<?xml version=\"1.0\"?><doc><item>data</item></doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithForm(XadesForm.Detached)
            .WithDataUri("document.xml")
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_cert]);
        result.IsSignatureValid.ShouldBeFalse();
    }

    [Fact]
    public async Task SignAsync_DetachedForm_WithEcdsa_ProducesValidSignature()
    {
        string xml = "<?xml version=\"1.0\"?><doc><item>ecdsa detached</item></doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_ecdsaCert)
            .WithForm(XadesForm.Detached)
            .WithDataUri("data.xml")
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_ecdsaCert], originalData: xmlBytes);
        result.IsSignatureValid.ShouldBeTrue();
        result.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task SignAsync_EnvelopingForm_WithEcdsa_ProducesValidSignature()
    {
        string xml = "<?xml version=\"1.0\"?><doc><item>ecdsa enveloping</item></doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_ecdsaCert)
            .WithForm(XadesForm.Enveloping)
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_ecdsaCert]);
        result.IsSignatureValid.ShouldBeTrue();
        result.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task SignAsync_DetachedForm_ExternalSigner_ProducesValidSignature()
    {
        string xml = "<?xml version=\"1.0\"?><doc><item>ext detached</item></doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithForm(XadesForm.Detached)
            .WithDataUri("file.xml")
            .WithExternalSigner(s_cert, new DelegatingExternalSigner(async data =>
            {
                using RSA rsa = s_cert.GetRSAPrivateKey()!;
                return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }))
            .WithSignatureAlgorithm("1.2.840.113549.1.1.11")
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_cert], originalData: xmlBytes);
        result.IsSignatureValid.ShouldBeTrue();
        result.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task SignAsync_EnvelopingForm_ExternalSigner_ProducesValidSignature()
    {
        string xml = "<?xml version=\"1.0\"?><doc><item>ext enveloping</item></doc>";
        byte[] xmlBytes = System.Text.Encoding.UTF8.GetBytes(xml);

        byte[] signed = await XadesSigner.Document(xmlBytes)
            .WithCertificate(s_cert)
            .WithForm(XadesForm.Enveloping)
            .WithExternalSigner(s_cert, new DelegatingExternalSigner(async data =>
            {
                using RSA rsa = s_cert.GetRSAPrivateKey()!;
                return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }))
            .WithSignatureAlgorithm("1.2.840.113549.1.1.11")
            .SignAsync();

        var result = new XadesSignatureValidator().Validate(signed, trustAnchors: [s_cert]);
        result.IsSignatureValid.ShouldBeTrue();
        result.Errors.ShouldBeEmpty();
    }

    private static System.Xml.XmlElement EnsureTestUnsignedSignatureProperties(
        System.Xml.XmlDocument doc,
        System.Xml.XmlElement qp,
        System.Xml.XmlNamespaceManager ns)
    {
        if (qp.SelectSingleNode("xades:UnsignedProperties", ns) is not System.Xml.XmlElement up)
        {
            up = doc.CreateElement("UnsignedProperties", XadesUris.XadesNamespace);
            qp.AppendChild(up);
        }

        if (up.SelectSingleNode("xades:UnsignedSignatureProperties", ns) is not System.Xml.XmlElement usp)
        {
            usp = doc.CreateElement("UnsignedSignatureProperties", XadesUris.XadesNamespace);
            up.AppendChild(usp);
        }

        return usp;
    }

    private sealed class CapturingTimestampFactory : ITimestampClientFactory
    {
        public byte[]? LastTimestampInput { get; private set; }

        public ITimestampClient Create(string tsaUrl) => new CapturingTimestampClient(this);

        private sealed class CapturingTimestampClient(CapturingTimestampFactory factory) : ITimestampClient
        {
            public Task<byte[]> GetTimestampAsync(
                ReadOnlyMemory<byte> dataToTimestamp,
                HashAlgorithmName hashAlgorithm,
                CancellationToken cancellationToken = default)
            {
                factory.LastTimestampInput = dataToTimestamp.ToArray();
                return Task.FromResult(TimestampTestResponseBuilder.CreateTokenForData(dataToTimestamp.Span, hashAlgorithm));
            }
        }
    }
}
