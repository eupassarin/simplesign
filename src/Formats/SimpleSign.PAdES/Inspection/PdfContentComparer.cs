using System.Globalization;
using SimpleSign.PAdES.Pdf;
using SimpleSign.PAdES.Pdf.Exceptions;
using SimpleSign.PAdES.Pdf.Model;

namespace SimpleSign.PAdES.Inspection;

/// <summary>
/// Whether two PDFs are the same document, and what differs when they are not (<see cref="PdfContentComparer"/>).
/// </summary>
/// <param name="SameContent">True when nothing but signatures tells them apart.</param>
/// <param name="Differences">What differs, one sentence each; empty when <paramref name="SameContent"/> is true.</param>
public sealed record PdfContentComparison(bool SameContent, IReadOnlyList<string> Differences);

/// <summary>
/// Compares what two PDFs show and do, whatever the way they are written: a document saved again by another tool
/// (other object numbers, another order, other compression, one revision instead of several) is the same document.
/// </summary>
/// <remarks>
/// <para>
/// This is the check for a signer that rewrites the whole file before signing it, instead of appending an incremental
/// update: the bytes of the version sent are gone, so "the signed file starts with the file sent" cannot tell whether
/// the document changed. The page tree is compared through the object graph, references followed on each side:
/// </para>
/// <list type="bullet">
/// <item>the page count, and per page its boxes and rotation (inherited ones included), its content streams decoded,
/// its resources (streams by their decoded data), its other entries, and its annotations;</item>
/// <item>the embedded files, by name and data;</item>
/// <item>the document's actions: <c>/OpenAction</c>, <c>/AA</c> and the <c>/JavaScript</c> name tree.</item>
/// </list>
/// <para>
/// Signatures are not differences: signature fields' widgets are left out of the annotations, and the AcroForm, the
/// DSS, the metadata and the document information are not compared. A reference to a page is compared by the page's
/// position, so an annotation's <c>/P</c> or a link's destination match on both sides.
/// </para>
/// <para>
/// It says nothing about the signatures themselves: validate them as usual (<see cref="Validation.PdfSignatureValidator"/>).
/// </para>
/// </remarks>
public static class PdfContentComparer
{
    private static readonly HashSet<string> s_streamKeys = new(StringComparer.Ordinal) { "Length", "Filter", "DecodeParms", "DL" };

    // A page's entries compared on their own (boxes, contents, resources, annotations), and those that say nothing about
    // what the page shows: the tree, the structure and the editor's private data.
    private static readonly HashSet<string> s_pageKeysApart = new(StringComparer.Ordinal)
    {
        "Type", "Parent", "Contents", "Resources", "MediaBox", "CropBox", "Rotate", "Annots",
        "StructParents", "Tabs", "Metadata", "PieceInfo", "LastModified", "Thumb", "ID",
    };

    /// <summary>Compares <paramref name="before"/> with <paramref name="after"/>.</summary>
    /// <param name="before">The document as it was sent.</param>
    /// <param name="after">The document as it came back, signed.</param>
    /// <returns>Whether they are the same document, and the differences.</returns>
    /// <exception cref="PdfStructureException">One of them cannot be read as a PDF.</exception>
    public static PdfContentComparison Compare(ReadOnlyMemory<byte> before, ReadOnlyMemory<byte> after)
    {
        var a = new Side(PdfDocument.Open(before).View());
        var b = new Side(PdfDocument.Open(after).View());
        var differences = new List<string>();

        if (a.Pages.Count != b.Pages.Count)
        {
            differences.Add(string.Create(CultureInfo.InvariantCulture, $"The page count differs: {a.Pages.Count} and {b.Pages.Count}."));
        }
        else
        {
            for (int i = 0; i < a.Pages.Count; i++)
            {
                ComparePage(a, b, i, differences);
            }
        }

        if (!SameEmbeddedFiles(before, after))
        {
            differences.Add("The embedded files differ.");
        }

        if (!SameActions(a, b))
        {
            differences.Add("The document's actions differ (/OpenAction, /AA or JavaScript).");
        }

        return new PdfContentComparison(differences.Count == 0, differences);
    }

    private static void ComparePage(Side a, Side b, int index, List<string> differences)
    {
        var pa = a.Pages[index];
        var pb = b.Pages[index];
        string page = (index + 1).ToString(CultureInfo.InvariantCulture);

        if (!Same(a, pa.MediaBox, b, pb.MediaBox) || !Same(a, pa.CropBox ?? pa.MediaBox, b, pb.CropBox ?? pb.MediaBox)
            || Normalize(pa.Rotate) != Normalize(pb.Rotate))
        {
            differences.Add($"Page {page}'s size or rotation differs.");
        }

        if (!SameContents(a, pa.Dictionary.Get(PdfName.Contents), b, pb.Dictionary.Get(PdfName.Contents)))
        {
            differences.Add($"Page {page}'s content differs.");
        }

        if (!Same(a, pa.Resources, b, pb.Resources))
        {
            differences.Add($"Page {page}'s resources (fonts, images) differ.");
        }

        var keys = pa.Dictionary.Keys.Concat(pb.Dictionary.Keys).Select(k => k.Value).Where(k => !s_pageKeysApart.Contains(k)).Distinct(StringComparer.Ordinal);
        if (keys.Any(k => !Same(a, pa.Dictionary.Get(k), b, pb.Dictionary.Get(k))))
        {
            differences.Add($"Page {page}'s entries differ.");
        }

        var annotsA = a.Annotations(pa);
        var annotsB = b.Annotations(pb);
        if (annotsA.Count != annotsB.Count || annotsA.Where((x, i) => !Same(a, x, b, annotsB[i])).Any())
        {
            differences.Add($"Page {page}'s annotations differ.");
        }
    }

    private static int Normalize(int rotate) => ((rotate % 360) + 360) % 360;

    private static bool SameContents(Side a, PdfObject? left, Side b, PdfObject? right)
    {
        byte[]? x = a.Contents(left);
        byte[]? y = b.Contents(right);
        return x is not null && y is not null ? x.AsSpan().SequenceEqual(y) : Same(a, left, b, right);
    }

    private static bool SameEmbeddedFiles(ReadOnlyMemory<byte> before, ReadOnlyMemory<byte> after)
    {
        var x = PdfEmbeddedFiles.Read(before).OrderBy(f => f.Name, StringComparer.Ordinal).ToList();
        var y = PdfEmbeddedFiles.Read(after).OrderBy(f => f.Name, StringComparer.Ordinal).ToList();
        return x.Count == y.Count && x.Zip(y).All(p => p.First.Name == p.Second.Name && p.First.Data.Span.SequenceEqual(p.Second.Data.Span));
    }

    private static bool SameActions(Side a, Side b)
    {
        if (!Same(a, a.Catalog?.Get("OpenAction"), b, b.Catalog?.Get("OpenAction")) || !Same(a, a.Catalog?.Get("AA"), b, b.Catalog?.Get("AA")))
        {
            return false;
        }

        var x = a.View.NameTree("JavaScript");
        var y = b.View.NameTree("JavaScript");
        return x.Count == y.Count && x.Zip(y).All(p => p.First.Key.Bytes.Span.SequenceEqual(p.Second.Key.Bytes.Span) && Same(a, p.First.Value, b, p.Second.Value));
    }

    /// <summary>
    /// Two objects of two documents mean the same: references followed on each side, a page by its position, numbers
    /// whatever their form, dictionaries entry by entry (a missing entry is null; <c>/Parent</c> left out), streams by
    /// their decoded data and their dictionary without the encoding entries.
    /// </summary>
    private static bool Same(Side a, PdfObject? left, Side b, PdfObject? right)
    {
        // An explicit stack instead of recursion: the objects come from files of others.
        var pending = new Stack<(PdfObject? Left, PdfObject? Right)>();
        var seen = new HashSet<(PdfObjectId, PdfObjectId)>();
        pending.Push((left, right));
        while (pending.Count > 0)
        {
            var (x, y) = pending.Pop();
            int? pageX = a.PageOf(x);
            int? pageY = b.PageOf(y);
            if (pageX is not null || pageY is not null)
            {
                if (pageX != pageY)
                {
                    return false;
                }

                continue;
            }

            if (x is PdfReference rx && y is PdfReference ry && !seen.Add((rx.Id, ry.Id)))
            {
                continue;
            }

            x = a.View.Resolve(x);
            y = b.View.Resolve(y);
            if (x is null || y is null)
            {
                if (x is null && y is null)
                {
                    continue;
                }

                return false;
            }

            if (x is PdfInteger or PdfReal && y is PdfInteger or PdfReal)
            {
                if (Number(x) != Number(y))
                {
                    return false;
                }

                continue;
            }

            if (x.Kind != y.Kind)
            {
                return false;
            }

            switch (x)
            {
                case PdfBoolean boolean when boolean.Value != ((PdfBoolean)y).Value:
                case PdfString text when !text.Bytes.Span.SequenceEqual(((PdfString)y).Bytes.Span):
                case PdfName name when name.Value != ((PdfName)y).Value:
                    return false;
                case PdfArray array:
                    var other = (PdfArray)y;
                    if (array.Count != other.Count)
                    {
                        return false;
                    }

                    for (int i = 0; i < array.Count; i++)
                    {
                        pending.Push((array[i], other[i]));
                    }

                    break;
                case PdfDictionary dictionary:
                    PushEntries(pending, dictionary, (PdfDictionary)y, ignoreEncoding: false);
                    break;
                case PdfStream stream:
                    var otherStream = (PdfStream)y;
                    byte[]? dx = a.Decode(stream);
                    byte[]? dy = b.Decode(otherStream);
                    bool decoded = dx is not null && dy is not null;
                    if (decoded ? !dx.AsSpan().SequenceEqual(dy) : !stream.Encoded.Span.SequenceEqual(otherStream.Encoded.Span))
                    {
                        return false;
                    }

                    PushEntries(pending, stream.Dictionary, otherStream.Dictionary, ignoreEncoding: decoded);
                    break;
                default:
                    break;
            }
        }

        return true;
    }

    private static void PushEntries(Stack<(PdfObject? Left, PdfObject? Right)> pending, PdfDictionary x, PdfDictionary y, bool ignoreEncoding)
    {
        foreach (string key in x.Keys.Concat(y.Keys).Select(k => k.Value).Distinct(StringComparer.Ordinal))
        {
            if (key == "Parent" || (ignoreEncoding && s_streamKeys.Contains(key)))
            {
                continue;
            }

            pending.Push((x.Get(key), y.Get(key)));
        }
    }

    private static double Number(PdfObject number) => number switch
    {
        PdfInteger integer => integer.Value,
        PdfReal real => real.Value,
        _ => double.NaN,
    };

    /// <summary>One of the two documents: its latest revision, its pages and where each page object is.</summary>
    private sealed class Side
    {
        public Side(PdfRevisionView view)
        {
            View = view;
            Pages = view.Pages;
            Catalog = view.Catalog;
            foreach (var page in Pages)
            {
                if (page.Id is { } id)
                {
                    _pageIndex.TryAdd(id, page.Index);
                }
            }
        }

        private readonly Dictionary<PdfObjectId, int> _pageIndex = [];

        public PdfRevisionView View { get; }

        public IReadOnlyList<PdfPage> Pages { get; }

        public PdfDictionary? Catalog { get; }

        /// <summary>The position of the page a reference points to; null when it is not a reference to a page.</summary>
        public int? PageOf(PdfObject? value) => value is PdfReference r && _pageIndex.TryGetValue(r.Id, out int i) ? i : null;

        /// <summary>A stream's data decoded; null when its filters cannot be decoded here.</summary>
        public byte[]? Decode(PdfStream stream)
        {
            try
            {
                return View.Document.DecodeStream(stream, View.Revision);
            }
            catch (Exception ex) when (ex is NotSupportedException or FormatException)
            {
                return null;
            }
        }

        /// <summary>A page's content streams decoded and joined, as one content stream (ISO 32000-1 §7.8.2); null when one cannot be decoded.</summary>
        public byte[]? Contents(PdfObject? contents)
        {
            var parts = View.Resolve(contents) switch
            {
                PdfStream stream => [stream],
                PdfArray array => array.Select(View.Resolve).ToList(),
                _ => [],
            };
            var joined = new List<byte>();
            foreach (var part in parts)
            {
                if (part is not PdfStream stream || Decode(stream) is not { } data)
                {
                    return null;
                }

                if (joined.Count > 0)
                {
                    joined.Add((byte)'\n');
                }

                joined.AddRange(data);
            }

            return [.. joined];
        }

        /// <summary>A page's annotations, without the widgets of signature fields.</summary>
        public List<PdfObject> Annotations(PdfPage page) =>
            View.Resolve(page.Dictionary.Get("Annots")) is PdfArray annots ? [.. annots.Where(a => !IsSignatureWidget(a))] : [];

        private bool IsSignatureWidget(PdfObject annotation)
        {
            if (View.Resolve(annotation) is not PdfDictionary widget || (View.Resolve(widget.Get(PdfName.Subtype)) as PdfName)?.Value != "Widget")
            {
                return false;
            }

            // The field type is on the widget (a field and its only widget merged) or inherited from a parent field.
            var field = widget;
            for (int depth = 0; field is not null && depth < 32; depth++)
            {
                if (View.Resolve(field.Get(PdfName.FT)) is PdfName type)
                {
                    return type.Value == "Sig";
                }

                field = View.Resolve(field.Get(PdfName.Parent)) as PdfDictionary;
            }

            return false;
        }
    }
}
