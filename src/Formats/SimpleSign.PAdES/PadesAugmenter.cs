using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SimpleSign.Core.Crypto;
using SimpleSign.Core.Extensions;
using SimpleSign.Core.Http;
using SimpleSign.Core.Policies;
using SimpleSign.Core.Revocation;
using SimpleSign.Core.Signing;
using SimpleSign.PAdES.Inspection;
using SimpleSign.PAdES.Signing;
using SimpleSign.PAdES.Validation;

namespace SimpleSign.PAdES;

/// <summary>The PDF after <see cref="PadesAugmenter.AugmentAsync"/>, with the levels before and after.</summary>
/// <param name="Document">The augmented PDF (the input when nothing had to be added).</param>
/// <param name="InitialLevel">The level the document had (its weakest signature).</param>
/// <param name="Level">The level it has now.</param>
public sealed record PadesAugmentationResult(byte[] Document, AdesBaselineLevel InitialLevel, AdesBaselineLevel Level);

/// <summary>
/// Raises the PAdES signatures of an already signed PDF to a higher baseline level (ETSI EN 319 142-1), with
/// incremental updates only, so every existing signature stays valid:
/// <list type="bullet">
/// <item>B-B → B-T: a document time-stamp (EN 319 142-1 allows it in place of a signature time-stamp);</item>
/// <item>→ B-LT: a DSS with the certificates and revocation data of every signature and time-stamp;</item>
/// <item>→ B-LTA: a document time-stamp over the DSS;</item>
/// <item><see cref="RenewArchive"/>: on a B-LTA, the validation data of the last document time-stamp and a new one
/// over it (archive renewal, before the last time-stamp's TSA certificate expires).</item>
/// </list>
/// <example><code>
/// var result = await PadesAugmenter.Document(signedPdf)
///     .WithTimestamp(new TimestampOptions(new Uri("https://tsa.example")))
///     .ToLevel(AdesBaselineLevel.Archive)
///     .AugmentAsync();
/// </code></example>
/// </summary>
public sealed class PadesAugmenter
{
    private readonly byte[] _pdf;
    private TimestampOptions? _timestamp;
    private IHttpClientProvider _httpClientProvider = DefaultHttpClientProvider.Instance;
    private IRevocationCache? _revocationCache;
    private SigningPolicy _signingPolicy = SigningPolicy.Default;
    private readonly List<ITrustAnchorProvider> _trustAnchors = [];
    private IChainRevocationChecker? _chainRevocationChecker;
    private AdesBaselineLevel _target = AdesBaselineLevel.Archive;
    private bool _renew;
    private ILogger _logger = NullLogger.Instance;

    private PadesAugmenter(byte[] pdf)
    {
        _pdf = pdf;
    }

    /// <summary>Starts augmenting <paramref name="signedPdf"/>.</summary>
    /// <param name="signedPdf">A PDF with at least one signature.</param>
    /// <returns>The augmenter.</returns>
    public static PadesAugmenter Document(byte[] signedPdf)
    {
        ArgumentNullException.ThrowIfNull(signedPdf);
        return new PadesAugmenter(signedPdf);
    }

    /// <summary>The TSA of the document time-stamps (needed for B-T and B-LTA).</summary>
    /// <param name="timestamp">The TSA.</param>
    /// <returns>This augmenter.</returns>
    public PadesAugmenter WithTimestamp(TimestampOptions timestamp)
    {
        _timestamp = timestamp ?? throw new ArgumentNullException(nameof(timestamp));
        return this;
    }

    /// <summary>The HTTP clients for OCSP, CRL and AIA (and the TSA, unless its options carry their own).</summary>
    /// <param name="httpClientProvider">The provider.</param>
    /// <returns>This augmenter.</returns>
    public PadesAugmenter WithHttpClientProvider(IHttpClientProvider httpClientProvider)
    {
        _httpClientProvider = httpClientProvider ?? throw new ArgumentNullException(nameof(httpClientProvider));
        return this;
    }

    /// <summary>
    /// A CRL cache shared with other operations: CRLs downloaded for B-LT are remembered, and a cached one is embedded
    /// when it was issued after the signature time-stamp's genTime and is still current — so extending a batch of
    /// older signatures downloads each CRL once (see <see cref="LongTermValidationOptions.RevocationCache"/>).
    /// </summary>
    /// <param name="cache">The cache, e.g. the <see cref="InMemoryRevocationCache"/> a <see cref="ChainRevocationChecker"/> uses.</param>
    /// <returns>This augmenter.</returns>
    public PadesAugmenter WithRevocationCache(IRevocationCache cache)
    {
        _revocationCache = cache ?? throw new ArgumentNullException(nameof(cache));
        return this;
    }

    /// <summary>
    /// The checks of each time-stamp the augmenter obtains: the <c>Timestamp</c> constraints of <paramref name="policy"/>
    /// (the TSA certificate chains to a trust anchor, is valid at the genTime and is not revoked), as a signer applies
    /// them. The other constraints of the policy concern the signing certificate and do not apply here. Default:
    /// <see cref="SigningPolicy.Default"/>, which checks the TSA certificate (valid at genTime, not revoked, status known).
    /// <see cref="TimestampOptions.ExpectedTsaCertificate"/> is enforced whatever the policy.
    /// </summary>
    /// <param name="policy">The signing policy.</param>
    /// <returns>This augmenter.</returns>
    public PadesAugmenter WithSigningPolicy(SigningPolicy policy)
    {
        _signingPolicy = policy ?? throw new ArgumentNullException(nameof(policy));
        return this;
    }

    /// <summary>
    /// Adds trust anchors for the TSA certificate of each time-stamp the augmenter obtains: it must chain to one of
    /// them when the policy's <c>Timestamp/ProspectiveCertificateChain</c> is not IGNORE (<see cref="WithSigningPolicy"/>).
    /// </summary>
    /// <param name="providers">The trust anchor providers (e.g. <c>DirectoryTrustAnchorProvider</c>, <c>TrustedList</c>).</param>
    /// <returns>This augmenter.</returns>
    public PadesAugmenter WithTrustAnchors(params ITrustAnchorProvider[] providers)
    {
        ArgumentNullException.ThrowIfNull(providers);
        _trustAnchors.AddRange(providers);
        return this;
    }

    /// <summary>
    /// The checker of the TSA chain's revocation, when the policy's <c>Timestamp/NotRevoked</c> or
    /// <c>Timestamp/RevocationDataAvailable</c> is not IGNORE. Default: one over <see cref="WithHttpClientProvider"/>.
    /// </summary>
    /// <param name="checker">The chain revocation checker.</param>
    /// <returns>This augmenter.</returns>
    public PadesAugmenter WithChainRevocationChecker(IChainRevocationChecker checker)
    {
        _chainRevocationChecker = checker ?? throw new ArgumentNullException(nameof(checker));
        return this;
    }

    /// <summary>The level to reach. Default: <see cref="AdesBaselineLevel.Archive"/> (B-LTA). A lower level than the document has changes nothing.</summary>
    /// <param name="level">The target level.</param>
    /// <returns>This augmenter.</returns>
    public PadesAugmenter ToLevel(AdesBaselineLevel level)
    {
        _target = level;
        return this;
    }

    /// <summary>On a document already at B-LTA, adds the validation data of its last document time-stamp and a new one over it.</summary>
    /// <returns>This augmenter.</returns>
    public PadesAugmenter RenewArchive()
    {
        _renew = true;
        _target = AdesBaselineLevel.Archive;
        return this;
    }

    /// <summary>The logger.</summary>
    /// <param name="logger">The logger.</param>
    /// <returns>This augmenter.</returns>
    public PadesAugmenter WithLogger(ILogger logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        return this;
    }

    /// <summary>Adds what the target level needs.</summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The augmented PDF and its levels.</returns>
    /// <exception cref="ArgumentException">The PDF has no signature.</exception>
    /// <exception cref="SigningException">
    /// <see cref="SigningErrorReason.LevelNotAchievable"/>: no TSA for a level that needs a time-stamp, or the
    /// revocation data of B-LT could not be collected.
    /// <see cref="SigningErrorReason.TimestampUntrusted"/>: a time-stamp is not from <see cref="TimestampOptions.ExpectedTsaCertificate"/>
    /// or its TSA is not trusted; <see cref="SigningErrorReason.TimestampCertificateNotValid"/>,
    /// <see cref="SigningErrorReason.TimestampCertificateRevoked"/>, <see cref="SigningErrorReason.TimestampRevocationStatusUnknown"/>:
    /// a <c>Timestamp</c> constraint of the policy (<see cref="WithSigningPolicy"/>).
    /// </exception>
    public async Task<PadesAugmentationResult> AugmentAsync(CancellationToken cancellationToken = default)
    {
        var initial = await LevelOfAsync(_pdf, cancellationToken).ConfigureAwait(false);
        var level = initial;
        byte[] pdf = _pdf;

        if (_target >= AdesBaselineLevel.Timestamped && level < AdesBaselineLevel.Timestamped)
        {
            pdf = await AppendDocumentTimestampAsync(pdf, cancellationToken).ConfigureAwait(false);
            level = AdesBaselineLevel.Timestamped;
        }

        if (_target >= AdesBaselineLevel.LongTerm && level < AdesBaselineLevel.LongTerm)
        {
            pdf = await EmbedValidationDataAsync(pdf, cancellationToken).ConfigureAwait(false);
            level = AdesBaselineLevel.LongTerm;
        }

        if (_target >= AdesBaselineLevel.Archive && (level < AdesBaselineLevel.Archive || _renew))
        {
            if (level == AdesBaselineLevel.Archive)
            {
                // Renewal: the validation data of the last document time-stamp first, then a new time-stamp over it.
                pdf = await EmbedValidationDataAsync(pdf, cancellationToken).ConfigureAwait(false);
            }

            pdf = await AppendDocumentTimestampAsync(pdf, cancellationToken).ConfigureAwait(false);
        }

        return new PadesAugmentationResult(pdf, initial, await LevelOfAsync(pdf, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// The level of a document: what the weakest of its signatures holds (document time-stamps aside). For a
    /// SubFilter other than ETSI.CAdES.detached it is not a PAdES baseline level (<see cref="ConformanceDetector.Detect"/>).
    /// </summary>
    private static async Task<AdesBaselineLevel> LevelOfAsync(byte[] pdf, CancellationToken cancellationToken)
    {
        using var stream = new MemoryStream(pdf, writable: false);
        var inspection = await PdfSignatureInspector.InspectAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (!inspection.Signatures.Any(s => !s.IsDocumentTimestamp))
        {
            throw new ArgumentException("The PDF has no signature to augment.", nameof(pdf));
        }

        return ConformanceDetector.DetectStructureOfDocument(inspection) switch
        {
            PAdESConformanceLevel.BaselineLTA => AdesBaselineLevel.Archive,
            PAdESConformanceLevel.BaselineLT => AdesBaselineLevel.LongTerm,
            PAdESConformanceLevel.BaselineT => AdesBaselineLevel.Timestamped,
            _ => AdesBaselineLevel.Basic,
        };
    }

    private async Task<byte[]> AppendDocumentTimestampAsync(byte[] pdf, CancellationToken cancellationToken)
    {
        var timestamp = _timestamp ?? throw new SigningException(
            "A document time-stamp is needed for this level: give the TSA with WithTimestamp.", SigningErrorReason.LevelNotAchievable);
        var client = CreateTimestampClient(timestamp);
        return await DocTimeStampWriter.AppendDocTimeStampAsync(
            pdf, timestamp.Endpoint.ToString(), (timestamp.HttpClientProvider ?? _httpClientProvider).GetClient(), _logger,
            tsaFactory: new FixedTimestampClientFactory(client), cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The TSA client, with each token checked as a signer checks it (<see cref="TimestampOptions.ExpectedTsaCertificate"/>
    /// and the policy's <c>Timestamp</c> constraints).
    /// </summary>
    private ITimestampClient CreateTimestampClient(TimestampOptions timestamp) =>
        new TimestampAcceptance(_signingPolicy, _trustAnchors, _chainRevocationChecker, _httpClientProvider, _logger)
            .Wrap(BaselineSigning.CreateTimestampClient(timestamp, null, _httpClientProvider, _logger), timestamp);

    /// <summary>A DSS update with the certificates and revocation data of every signature and time-stamp in the document.</summary>
    private async Task<byte[]> EmbedValidationDataAsync(byte[] pdf, CancellationToken cancellationToken)
    {
        using var stream = new MemoryStream(pdf, writable: false);
        var inspection = await PdfSignatureInspector.InspectAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);
        var embedder = new LtvEmbedder(_httpClientProvider, _logger) { RevocationCache = _revocationCache };
        var required = new List<X509Certificate2>();
        var parsed = new List<CmsSignedData>();
        try
        {
            foreach (var signature in inspection.Signatures.Where(s => !s.CmsRawData.IsEmpty))
            {
                var cms = CmsParser.Parse(signature.CmsRawData.ToArray());
                parsed.Add(cms);
                if (cms.SignerCertificate is not { } signer)
                {
                    continue;
                }

                List<X509Certificate2> chain = [signer, .. cms.Certificates.Where(c => !c.RawData.AsSpan().SequenceEqual(signer.RawData))];
                pdf = await embedder.EmbedLtvDataAsync(
                    pdf, chain, cms.SignatureTimestampToken, [], new LongTermValidationOptions(), _trustAnchors, cancellationToken).ConfigureAwait(false);
                required.Add(signer);
                if (cms.SignatureTimestampToken is { } token && CmsParser.Parse(token) is { SignerCertificate: { } tsa } tokenCms)
                {
                    parsed.Add(tokenCms);
                    required.Add(tsa);
                }
            }

            using var output = new MemoryStream(pdf, writable: false);
            var dss = await DssExtractor.TryReadFullDssDataAsync(output, cancellationToken, _logger).ConfigureAwait(false);
            if (LtvEmbedder.FindEvidenceGap(dss, required) is { } gap)
            {
                throw new SigningException(
                    $"The revocation data of the signatures could not all be collected: the B-LT level cannot be reached. {gap}",
                    SigningErrorReason.LevelNotAchievable);
            }

            return pdf;
        }
        catch (CryptographicException ex)
        {
            throw new SigningException($"A signature of the PDF cannot be read: {ex.Message}", SigningErrorReason.LevelNotAchievable, ex);
        }
        finally
        {
            foreach (var cms in parsed)
            {
                foreach (var certificate in cms.Certificates)
                {
                    certificate.Dispose();
                }
            }
        }
    }
}
