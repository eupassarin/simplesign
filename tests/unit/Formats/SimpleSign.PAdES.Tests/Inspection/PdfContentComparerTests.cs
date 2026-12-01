using System.Globalization;
using System.IO.Compression;
using System.Text;
using Shouldly;
using SimpleSign.PAdES.Inspection;
using SimpleSign.PAdES.Pdf.Model;
using SimpleSign.PAdES.Pdf.Writing;
using SimpleSign.TestHelpers;
using Xunit;
using static SimpleSign.PAdES.Tests.Envelope.EnvelopeTestData;

namespace SimpleSign.PAdES.Tests.Inspection;

[Trait("Category", "Unit")]
public sealed class PdfContentComparerTests
{
    [Fact]
    public void Compare_TheSameFile_IsSameContent()
    {
        byte[] pdf = Document();

        var result = PdfContentComparer.Compare(pdf, pdf);

        result.SameContent.ShouldBeTrue();
        result.Differences.ShouldBeEmpty();
    }

    [Fact]
    public async Task Compare_SignedIncrementally_IsSameContent()
    {
        using var certificate = TestCertificateFactory.CreateSelfSignedCert("CN=Signer");
        byte[] pdf = Document();

        byte[] signed = await PadesSigner.Document(pdf).WithCertificate(certificate).SignAsync();

        PdfContentComparer.Compare(pdf, signed).SameContent.ShouldBeTrue();
    }

    [Fact]
    public async Task Compare_RewrittenByAnotherToolThenSigned_IsSameContent()
    {
        using var certificate = TestCertificateFactory.CreateSelfSignedCert("CN=Signer");
        byte[] pdf = Document();
        byte[] rewritten = Rewrite(pdf);
        rewritten.AsSpan(0, 200).SequenceEqual(pdf.AsSpan(0, 200)).ShouldBeFalse();

        byte[] signed = await PadesSigner.Document(rewritten).WithCertificate(certificate).SignAsync();

        var result = PdfContentComparer.Compare(pdf, signed);
        result.Differences.ShouldBeEmpty();
        result.SameContent.ShouldBeTrue();
    }

    [Fact]
    public async Task Compare_EnvelopeRewrittenThenSignedInItsField_IsSameContent()
    {
        using var certificate = TestCertificateFactory.CreateSelfSignedCert("CN=Signer");
        byte[] prepared = await PrepareAsync(Document(), certificate);

        byte[] signed = await PadesSigner.Document(Rewrite(prepared)).WithCertificate(certificate).WithEnvelopeField("SimpleSign_1").SignAsync();

        PdfContentComparer.Compare(prepared, signed).Differences.ShouldBeEmpty();
    }

    [Fact]
    public async Task Compare_TextChangedInTheRewriteThenSigned_ContentDiffers()
    {
        using var certificate = TestCertificateFactory.CreateSelfSignedCert("CN=Signer");
        byte[] prepared = await PrepareAsync(Document(), certificate);

        byte[] tampered = Rewrite(prepared, data => data.Replace("R$ 1.000", "R$ 9.000", StringComparison.Ordinal));
        byte[] signed = await PadesSigner.Document(tampered).WithCertificate(certificate).WithEnvelopeField("SimpleSign_1").SignAsync();

        var result = PdfContentComparer.Compare(prepared, signed);
        result.SameContent.ShouldBeFalse();
        result.Differences.ShouldBe(["Page 1's content differs."]);
    }

    [Fact]
    public void Compare_AnotherFont_ResourcesDiffer() =>
        PdfContentComparer.Compare(Document(), Document(font: "Courier")).Differences.ShouldBe(["Page 1's resources (fonts, images) differ."]);

    [Fact]
    public void Compare_OnePageMore_PageCountDiffers() =>
        PdfContentComparer.Compare(Document(), Document(secondPage: true)).Differences.ShouldBe(["The page count differs: 1 and 2."]);

    [Fact]
    public void Compare_AnAnnotationMore_AnnotationsDiffer() =>
        PdfContentComparer.Compare(Document(), Document(annotation: true)).Differences.ShouldBe(["Page 1's annotations differ."]);

    [Fact]
    public void Compare_RotatedPage_SizeOrRotationDiffers() =>
        PdfContentComparer.Compare(Document(), Document(rotate: 90)).Differences.ShouldBe(["Page 1's size or rotation differs."]);

    [Fact]
    public void Compare_JavaScriptOnOpening_ActionsDiffer() =>
        PdfContentComparer.Compare(Document(), Document(openAction: true)).Differences.ShouldBe(["The document's actions differ (/OpenAction, /AA or JavaScript)."]);

    [Fact]
    public async Task Compare_TheDocumentAndItsEnvelope_EmbeddedFilesDiffer()
    {
        using var certificate = TestCertificateFactory.CreateSelfSignedCert("CN=Signer");
        byte[] pdf = Document();

        byte[] prepared = await PrepareAsync(pdf, certificate);

        // The envelope's empty signature field is not a difference; its manifest is.
        PdfContentComparer.Compare(pdf, prepared).Differences.ShouldBe(["The embedded files differ."]);
    }

    [Fact]
    public void Compare_AnnotationPointingToItsPage_MatchesByPosition() =>
        PdfContentComparer.Compare(Document(annotation: true), Rewrite(Document(annotation: true))).SameContent.ShouldBeTrue();

    /// <summary>A one-page document with a line of text, built by hand.</summary>
    private static byte[] Document(string font = "Helvetica", bool secondPage = false, bool annotation = false, int rotate = 0, bool openAction = false)
    {
        string content = "BT /F1 18 Tf 72 700 Td (Contrato de aluguel: R$ 1.000 por mes) Tj ET";
        string annots = annotation ? " /Annots [<< /Type /Annot /Subtype /Text /Rect [72 600 92 620] /Contents (Nota) /P 3 0 R >>]" : "";
        string rotation = rotate != 0 ? string.Create(CultureInfo.InvariantCulture, $" /Rotate {rotate}") : "";
        string kids = secondPage ? "[3 0 R 6 0 R] /Count 2" : "[3 0 R] /Count 1";
        string action = openAction ? " /OpenAction << /S /JavaScript /JS (app.alert\\(1\\)) >>" : "";
        var objects = new List<string>
        {
            $"<< /Type /Catalog /Pages 2 0 R{action} >>",
            $"<< /Type /Pages /Kids {kids} >>",
            $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.28 841.89] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >>{annots}{rotation} >>",
            $"<< /Length {content.Length} >>\nstream\n{content}\nendstream",
            $"<< /Type /Font /Subtype /Type1 /BaseFont /{font} >>",
        };
        if (secondPage)
        {
            objects.Add("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.28 841.89] >>");
        }

        var text = new StringBuilder("%PDF-1.7\n");
        var offsets = new List<int>();
        for (int i = 0; i < objects.Count; i++)
        {
            offsets.Add(Encoding.Latin1.GetByteCount(text.ToString()));
            text.Append(CultureInfo.InvariantCulture, $"{i + 1} 0 obj\n{objects[i]}\nendobj\n");
        }

        int xref = Encoding.Latin1.GetByteCount(text.ToString());
        text.Append(CultureInfo.InvariantCulture, $"xref\n0 {objects.Count + 1}\n0000000000 65535 f \n");
        foreach (int offset in offsets)
        {
            text.Append(CultureInfo.InvariantCulture, $"{offset:D10} 00000 n \n");
        }

        text.Append(CultureInfo.InvariantCulture, $"trailer\n<< /Size {objects.Count + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        return Encoding.Latin1.GetBytes(text.ToString());
    }

    /// <summary>
    /// The document saved again the way some signers do before signing (the gov.br's, for one): one revision, every
    /// object renumbered in reverse order, uncompressed streams compressed and compressed ones written plain.
    /// <paramref name="change"/> edits the decoded streams on the way (a document changed before it is signed).
    /// </summary>
    private static byte[] Rewrite(byte[] pdf, Func<string, string>? change = null)
    {
        var document = PdfDocument.Open(pdf);
        var numbers = document.ObjectNumbers().Where(n => document.GetObject(n)?.Value is not PdfStream { } s || !IsStructural(s)).ToList();
        var renumbered = numbers.OrderByDescending(n => n).Select((n, i) => (n, i + 1)).ToDictionary(p => p.n, p => p.Item2);

        PdfObject Renumber(PdfObject value) => value switch
        {
            PdfReference r => renumbered.TryGetValue(r.Id.Number, out int to) ? new PdfReference(to) : PdfNull.Instance,
            PdfArray a => new PdfArray(a.Select(Renumber)),
            PdfDictionary d => new PdfDictionary(d.RawEntries.Select(e => new PdfDictionaryEntry(e.Key, Renumber(e.Value)))),
            PdfStream s => Restream(s),
            _ => value,
        };

        PdfStream Restream(PdfStream stream)
        {
            var dictionary = (PdfDictionary)Renumber(stream.Dictionary);
            bool compressed = stream.Dictionary.ContainsKey(PdfName.Filter);
            byte[] data = document.DecodeStream(stream);
            if (change is not null)
            {
                data = Encoding.Latin1.GetBytes(change(Encoding.Latin1.GetString(data)));
            }

            if (!compressed)
            {
                using var output = new MemoryStream();
                using (var zlib = new ZLibStream(output, CompressionLevel.Optimal))
                {
                    zlib.Write(data);
                }

                data = output.ToArray();
            }

            var entries = dictionary.RawEntries.Where(e => e.Key.Value is not ("Length" or "Filter" or "DecodeParms")).ToList();
            entries.Add(new PdfDictionaryEntry(PdfName.Length, new PdfInteger(data.Length)));
            if (!compressed)
            {
                entries.Add(new PdfDictionaryEntry(PdfName.Filter, PdfName.Of("FlateDecode")));
            }

            return new PdfStream(new PdfDictionary(entries), data);
        }

        using var file = new MemoryStream();
        file.Write("%PDF-1.7\n%\xF6\xE4\xFC\xDF\n"u8);
        var offsets = new SortedDictionary<int, long>();
        foreach (var (from, to) in renumbered.OrderBy(p => p.Value))
        {
            offsets[to] = file.Position;
            file.Write(PdfObjectSerializer.Write(to, Renumber(document.GetObject(from)!.Value)).Bytes);
        }

        long xref = file.Position;
        var tail = new StringBuilder();
        tail.Append(CultureInfo.InvariantCulture, $"xref\n0 {offsets.Count + 1}\n0000000000 65535 f \n");
        foreach (long offset in offsets.Values)
        {
            tail.Append(CultureInfo.InvariantCulture, $"{offset:D10} 00000 n \n");
        }

        int root = renumbered[document.RootId!.Value.Number];
        tail.Append(CultureInfo.InvariantCulture, $"trailer\n<< /Size {offsets.Count + 1} /Root {root} 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        file.Write(Encoding.Latin1.GetBytes(tail.ToString()));
        return file.ToArray();
    }

    private static bool IsStructural(PdfStream stream) => (stream.Dictionary.Get(PdfName.Type) as PdfName)?.Value is "XRef" or "ObjStm";
}
