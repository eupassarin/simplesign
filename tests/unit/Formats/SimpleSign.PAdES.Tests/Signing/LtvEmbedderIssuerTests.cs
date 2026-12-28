using System.Net;
using System.Security.Cryptography.X509Certificates;
using Shouldly;
using SimpleSign.Core.Extensions;
using SimpleSign.Core.Signing;
using SimpleSign.PAdES.Signing;
using SimpleSign.PAdES.Validation;
using SimpleSign.TestHelpers;
using Xunit;

namespace SimpleSign.PAdES.Tests.Signing;

/// <summary>The issuers the chain lacks: downloaded (.crt, .p7c), taken from the trust anchors, or not needed (issue 364).</summary>
[Trait("Category", "Unit")]
public sealed class LtvEmbedderIssuerTests : IDisposable
{
    private const string Host = "http://198.51.100.20/";
    private readonly SyntheticPki _pki = new(
        crlDistributionPoint: Host + "leaf.crl",
        intermediateCrlDistributionPoint: Host + "intermediate.crl",
        intermediateCaIssuersUrl: Host + "root.p7c",
        leafCaIssuersUrl: Host + "intermediate.p7c");
    private readonly X509Certificate2 _cross;
    private readonly X509Certificate2 _otherRoot;
    private readonly Dictionary<string, byte[]> _served;
    private readonly HttpClient _http;

    public LtvEmbedderIssuerTests()
    {
        (_cross, _otherRoot, byte[] otherCrl) = _pki.CrossSignRoot(Host + "other.crl");
        _served = new Dictionary<string, byte[]>(StringComparer.Ordinal)
        {
            ["leaf.crl"] = _pki.BuildLeafCrl(),
            ["intermediate.crl"] = _pki.BuildIntermediateCrl(),
            ["other.crl"] = otherCrl,
        };
        _http = new HttpClient(new MockHttpHandler(request => Task.FromResult(
            _served.TryGetValue(request.RequestUri!.AbsolutePath.TrimStart('/'), out byte[]? bytes)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) }
                : new HttpResponseMessage(HttpStatusCode.NotFound))));
    }

    public void Dispose()
    {
        _http.Dispose();
        _cross.Dispose();
        _otherRoot.Dispose();
        _pki.Dispose();
    }

    [Fact(DisplayName = "A cross-signed root is completed by its self-signed version, from the .p7c of the CA it issued")]
    public async Task EmbedLtvDataAsync_CrossSignedRoot_FindsItsSelfSignedVersion()
    {
        _served["root.p7c"] = Bundle(_cross, _pki.RootCa);

        var dss = await EmbedAsync([_pki.Leaf, _pki.IntermediateCa, _cross]);

        LtvEmbedder.FindEvidenceGap(dss, [_pki.Leaf, _pki.IntermediateCa, _cross]).ShouldBeNull();
        dss.GlobalCerts.ShouldContain(raw => raw.SequenceEqual(_pki.RootCa.RawData));
        dss.GlobalCrls.ShouldContain(raw => raw.SequenceEqual(_served["other.crl"]));
    }

    [Fact(DisplayName = "Issuers served as PKCS#7 bundles are read")]
    public async Task EmbedLtvDataAsync_IssuersInP7c_AreEmbedded()
    {
        _served["intermediate.p7c"] = Bundle(_pki.IntermediateCa);
        _served["root.p7c"] = Bundle(_cross, _pki.RootCa);

        var dss = await EmbedAsync([_pki.Leaf]);

        LtvEmbedder.FindEvidenceGap(dss, [_pki.Leaf]).ShouldBeNull();
        dss.GlobalCerts.ShouldContain(raw => raw.SequenceEqual(_pki.RootCa.RawData));
        dss.GlobalCerts.ShouldNotContain(raw => raw.SequenceEqual(_cross.RawData));
    }

    [Theory(DisplayName = "An issuer that cannot be downloaded is taken from the trust anchors")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EmbedLtvDataAsync_IssuerInTrustAnchors_IsEmbedded(bool otherRoot)
    {
        var dss = await EmbedAsync([_pki.Leaf, _pki.IntermediateCa, _cross], new InMemoryTrustAnchors(otherRoot ? _otherRoot : _pki.RootCa));

        LtvEmbedder.FindEvidenceGap(dss, [_pki.Leaf, _pki.IntermediateCa, _cross]).ShouldBeNull();
    }

    [Fact(DisplayName = "A certificate with the issuer's name and another key is not embedded, and the gap names the certificate")]
    public async Task EmbedLtvDataAsync_OnlyAnImpostorAvailable_ReportsTheMissingIssuer()
    {
        using var unrelated = new SyntheticPki();
        _served["root.p7c"] = Bundle(unrelated.RootCa);

        var dss = await EmbedAsync([_pki.Leaf, _pki.IntermediateCa], new InMemoryTrustAnchors(unrelated.RootCa));

        dss.GlobalCerts.ShouldNotContain(raw => raw.SequenceEqual(unrelated.RootCa.RawData));
        LtvEmbedder.FindEvidenceGap(dss, [_pki.Leaf, _pki.IntermediateCa]).ShouldNotBeNull().ShouldContain(_pki.IntermediateCa.Subject);
    }

    private async Task<DssValidationData> EmbedAsync(X509Certificate2[] chain, params ITrustAnchorProvider[] anchors)
    {
        byte[] signed = await PadesSigner.Document(TestPdfFactory.CreateMinimalPdf()).WithCertificate(_pki.Leaf).WithLevel(AdesBaselineProfile.Basic()).SignAsync();
        byte[] pdf = await new LtvEmbedder(_http).EmbedLtvDataAsync(signed, chain, null, [], new LongTermValidationOptions(), anchors, CancellationToken.None);
        using var stream = new MemoryStream(pdf);
        return await DssExtractor.TryReadFullDssDataAsync(stream, CancellationToken.None);
    }

    private static byte[] Bundle(params X509Certificate2[] certificates) =>
        new X509Certificate2Collection(certificates.Select(PublicOnly).ToArray()).Export(X509ContentType.Pkcs7)!;

    private static X509Certificate2 PublicOnly(X509Certificate2 certificate) =>
        SimpleSign.Core.Crypto.CertificateLoader.LoadCertificate(certificate.RawData);
}
