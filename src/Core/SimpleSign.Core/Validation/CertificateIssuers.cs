using System.Security.Cryptography.X509Certificates;
using SimpleSign.Core.Extensions;

namespace SimpleSign.Core.Validation;

/// <summary>
/// Finds the certificates that complete a path, for the validation material of a signature: an issuer, or the
/// self-signed version of a cross-signed root. A candidate counts only when its key fits, never by its name alone.
/// </summary>
internal static class CertificateIssuers
{
    /// <summary>
    /// Whether <paramref name="candidate"/> is the self-signed version of the cross-signed CA certificate
    /// <paramref name="certificate"/>: the same name and the same key. A path that reaches one also ends at the other,
    /// so the issuer of the cross-signed version is not needed. Only between CA certificates: a signer's own
    /// revocation data are never dispensed with.
    /// </summary>
    internal static bool IsSelfSignedVersionOf(X509Certificate2 candidate, X509Certificate2 certificate) =>
        !certificate.IsSelfSigned() &&
        candidate.IsSelfSigned() &&
        IsCertificateAuthority(certificate) &&
        IsCertificateAuthority(candidate) &&
        candidate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.SubjectName.RawData) &&
        candidate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(certificate.PublicKey.ExportSubjectPublicKeyInfo()) &&
        EmbeddedRevocationEvidence.IsIssuedBy(candidate, candidate);

    /// <summary>
    /// Whether the path of <paramref name="certificate"/> cannot go on with <paramref name="available"/>: it is not
    /// self-signed, its issuer is missing and so is its own self-signed version.
    /// </summary>
    internal static bool IsIssuerMissing(X509Certificate2 certificate, IReadOnlyCollection<X509Certificate2> available) =>
        !certificate.IsSelfSigned() &&
        !EmbeddedRevocationEvidence.IsNoCheckResponder(certificate) &&
        available.FindIssuerOf(certificate) is null &&
        !available.Any(candidate => IsSelfSignedVersionOf(candidate, certificate));

    /// <summary>
    /// The candidate that completes the path of <paramref name="certificate"/>, or null: its self-signed version first
    /// (the path ends there), then a self-signed issuer, then any other issuer.
    /// </summary>
    internal static X509Certificate2? Choose(X509Certificate2 certificate, IEnumerable<X509Certificate2> candidates)
    {
        X509Certificate2? issuer = null;
        foreach (var candidate in candidates)
        {
            if (IsSelfSignedVersionOf(candidate, certificate))
            {
                return candidate;
            }

            if ((issuer is null || (!issuer.IsSelfSigned() && candidate.IsSelfSigned())) &&
                EmbeddedRevocationEvidence.IsIssuedBy(certificate, candidate))
            {
                issuer = candidate;
            }
        }

        return issuer;
    }

    /// <summary>
    /// The certificates of <paramref name="providers"/> (anchors and intermediates) that complete the paths of
    /// <paramref name="certificates"/>, their own issuers included. The providers keep owning them.
    /// </summary>
    internal static List<X509Certificate2> FromTrustAnchors(
        IReadOnlyCollection<X509Certificate2> certificates, IReadOnlyList<ITrustAnchorProvider>? providers)
    {
        var found = new List<X509Certificate2>();
        if (providers is null or [] || !certificates.Any(certificate => IsIssuerMissing(certificate, certificates)))
        {
            return found;
        }

        List<X509Certificate2> candidates = [.. providers.SelectMany(provider => provider.GetTrustAnchors().Concat(provider.GetIntermediateCertificates()))];
        List<X509Certificate2> available = [.. certificates];
        for (int i = 0; i < available.Count; i++)
        {
            if (IsIssuerMissing(available[i], available) && Choose(available[i], candidates) is { } chosen)
            {
                available.Add(chosen);
                found.Add(chosen);
            }
        }

        return found;
    }

    private static bool IsCertificateAuthority(X509Certificate2 certificate) =>
        certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(extension => extension.CertificateAuthority);
}
