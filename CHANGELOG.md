# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.19.1] - 2026-12-28

### Added

- `LtvCertificateEvidence.Subject`: the certificate each item of a CAdES evidence collection is about.

### Changed

- When B-LT cannot be reached, the `SigningException` (`LevelNotAchievable`) of the signers and augmenters names the
  certificate whose evidence is incomplete and why, instead of saying that no revocation data could be collected.

### Fixed

- **B-LT with a time-stamp whose token carries a cross-signed root** (`TimestampOptions.Sectigo`, Entrust's TSA) failed
  with `LevelNotAchievable` in PAdES, CAdES and XAdES: the issuer of the cross-signed root was required. It no longer is
  when the self-signed version of that root (same name and key) is available, and the PAdES signer looks for it.
- A missing issuer is also looked for in the configured trust anchors (`WithTrustAnchors`, `WithProfile`), never in the
  operating system's store. The PAdES signer reads issuers served as a PKCS#7 bundle (`.p7c`), and takes an issuer
  only when its key verifies the certificate.
- XAdES `RevocationValues` with both kinds of revocation data had `OCSPValues` before `CRLValues`, against the XAdES
  schema's order (EU DSS: "The structure of the signature is not valid!").

### Security

- `System.Security.Cryptography.Xml` 10.0.16 (from 10.0.14), which brings `Microsoft.Bcl.Cryptography` 10.0.16: the
  earlier one has a denial of service vulnerability (CVE-2026-128145, GHSA-jhxf-6qff-p2jg). The Agent is published with
  the .NET 10.0.16 runtime for the same reason.

## [0.19.0] - 2026-12-01

### Added

- **`PdfContentComparer.Compare(before, after)`** in `SimpleSign.PAdES.Inspection`: whether two PDFs are the same
  document whatever the way they are written, and what differs (`PdfContentComparison`). Some signers save the whole
  file again before signing it (other object numbers, object streams, other compression) instead of appending an
  incremental update, so "the signed file starts with the file sent" no longer holds; this compares the page count,
  each page's boxes, rotation, decoded content, resources and annotations, the embedded files and the document's
  actions, through the object graph, leaving out signature fields' widgets, the AcroForm, the DSS and the metadata.
- **`PdfStructureReader.ReadEmptySignatureFieldNamesAsync(stream)`**: the fully qualified names of a PDF's empty
  signature fields, the ones `SignatureFieldOptions.ExistingFieldName` can sign. `ReadSignatureFieldsAsync` reads
  signature dictionaries, so it never listed an empty field (`!IsSigned` was always empty).
- `FiscalSignatureResult.BatchEventId`: in an eSocial or EFD-Reinf batch, the Id of the `evento` that holds the
  signature. `XmlDsigSignerBuilder.Document` and `XmlDsigDeferredSignerBuilder.Document`: the XML to sign, for extensions that
  check the input.

### Fixed

- **eSocial and EFD-Reinf batches (`envioLoteEventos`)** in `SimpleSign.Brazil.Fiscal`. Signing one with the
  `ESocial` or `Reinf` layout signed the batch itself (eSocial: the whole batch with `URI=""`); it is now refused with
  an `ArgumentException` that says to sign each event before building the batch (`FiscalXmlSigner`, `brasil fiscal
  sign`). Validating one checked each event's `URI=""` against the whole batch and reported correct signatures as
  broken; each event is now validated as the document it was when signed, and `brasil fiscal validate` shows the event.

## [0.18.0] - 2026-11-27

### Added

- **Plain XML-DSig signatures in `SimpleSign.XAdES`** (ADR 0034): `XmlDsigSigner` signs an element by its Id
  (`WithSignedElement`) or the whole document with an enveloped W3C XML Signature, no XAdES properties, the signature
  after the element or at the end of the root (`WithPlacement`), `SignAllAsync` for a batch. The signing policy, the
  trust anchors and the audit sink apply as in XAdES. `XmlDsigDeferredSigner` makes it in two phases (ADR 0028), and
  `XmlDsigValidator` checks digests, signature values, duplicate Ids (signature wrapping) and, with a trust profile, the
  signer chain (an anchor at any level; the issuers KeyInfo lacks are downloaded from the AIA, under the outbound policy
  of the `IHttpClientProvider` it is given).
- **`SimpleSign.Brazil.Fiscal` is back**, on `XmlDsigSigner` (removed in 0.13.0; the last version with it was 0.12.0):
  NF-e/NFC-e, events, inutilização, CT-e, MDF-e, NFS-e DPS, eSocial and EFD-Reinf. `FiscalXmlSigner.Document(xml,
  FiscalDocumentProfile.NFe)` returns a builder set for the layout, the ICP-Brasil anchors and the layout's signing
  policy; `FiscalXmlSigner.Deferred` makes it in two phases; `FiscalXmlValidator` checks the signatures, the layout, the
  ICP-Brasil chain and the CNPJ/CPF. `FiscalPolicies.Sefaz` is the ICP-Brasil signing policy with SHA-1 accepted as the
  signature digest, as the SEFAZ layouts mandate. Unlike 0.12.0, the certificate is checked against the policy before
  signing, and the API is a builder (`FiscalXmlSigner.Sign(xml, profile, cert)` is gone).
- **`SimpleSign.Brazil.IcpBrasil.Xades` is back** (removed in 0.13.0): `WithIcpBrasilPolicy` on `XadesSignerBuilder` and
  `XadesDeferredSignerBuilder` (AD-RB, AD-RT, AD-RV, AD-RC, AD-RA), `IcpBrasilXadesPolicyValidator` (the rules of the
  XML PAs) and `IcpBrasilXadesPolicies.RefreshAsync` (the verified `LPA_XAdES.xml`).
- **CLI**: `simplesign xmldsig sign|validate`; `deferred complete` completes an XML-DSig session. The `brasil` extension
  adds `brasil fiscal sign --layout nfe|cte|…` and `brasil fiscal validate`, `brasil cades sign` and `brasil xades sign`
  with `--icp-policy`, and the `fiscal-sefaz` signing policy preset.
- **CLI extension contract** (still version 1): `CliSignRequest.Command` names the standard command a pass-through
  command runs (`sign`, `cades sign`, `xades sign`, `xmldsig sign`), configured with `ConfigureCades`,
  `ConfigureXades` or `ConfigureXmlDsig`; `SignAll` signs a batch. An extension that sets them needs a CLI that has
  them. `SimpleSign.Cli.Extensibility` now depends on `SimpleSign.CAdES`. `SimpleSign.Brazil.Cli` uses them, so its
  `minCliVersion` is 0.18.0 (the other extensions keep 0.13.0).
- **SHA-1 for an XML-DSig `SignedInfo` only**: `Pkcs11Signer`, `CscSigner` and `PscSigner` hash it with SHA-1 when asked
  (CMS signed attributes are still refused), and the Agent's `/api/sign` takes `hashAlgorithm: SHA1` for a `SignedInfo`
  whose SignatureMethod is rsa-sha1 with an RSA key, and nothing else.
- **The Brazilian notes in `cades validate` and `xades validate`**: the Lei 14.063 level, the hierarchy and certificate
  type, the CPF/CNPJ, the registrations, the declared policy (for XAdES, the rules of the ICP-Brasil XML PA, checked by
  `IcpBrasilXadesPolicyValidator`), in the text and in `--json` (`lei14063`, `brasil`), as `validate` shows them for a
  PDF. For that, `CadesSignatureValidator` and `XadesSignatureValidator` (`ValidateAsync`) ask the trust frameworks'
  chain validation for its data, without revocation and without changing the verdict, and their results carry
  `ChainValidationRegion`, `PolicyLevel`, `SignerId`, `SignerIdType` and `ChainValidationMetadata`;
  `ValidationOptions.ChainValidationProviders` gives providers beside the profile's; `Lei14063.Classify(indication,
  metadata)` classifies any format; `CliSignatureFacts` gains `Format`, `Indication`, `Chain`, `Xades` and `SignedXml`.
- **TestBench**: the XML page signs under an ICP-Brasil policy again, and the ICP-Brasil types of the XML and CAdES pages
  run through the CLI too (`brasil xades sign`, `brasil cades sign`). The XML page has a **Fiscal XML** signature type
  (the layout to choose, NF-e, event, CT-e and eSocial samples, the `fiscal-sefaz` signing policy preset), signed through
  the library or `brasil fiscal sign`, in one call or in two phases, and checked with `FiscalXmlValidator`. Playbooks
  `icp-brasil-cades`, `icp-brasil-xades` and `fiscal-xmldsig`.

- **`SigningWarning.Reason`** (`SigningErrorReason?`) and the codes `SigningWarningCode.SignatureTimestampRefused` (7)
  and `ArchiveTimestampRefused` (8). A timestamp left out under `ReturnLowerLevel` now tells why:
  `TimestampCertificateNotValid`, `TimestampCertificateRevoked`, `TimestampRevocationStatusUnknown` (the `*Refused`
  codes), or `TimestampInvalid` / `NetworkFailure` (the `*Unavailable` codes) (#341).

### Changed (Breaking)

- **The TSA certificate is checked by default** (#341). `SigningPolicy.Default` sets `Timestamp/NotExpired`,
  `Timestamp/NotRevoked` and `Timestamp/RevocationDataAvailable` to FAIL (they were IGNORE since 0.11.0). Every
  signature and archive timestamp obtained while signing is checked once received and before it is embedded: its
  TSA certificate valid at the token's genTime, and the TSA chain not revoked with a known status. Omitting
  `WithSigningPolicy` and passing `SigningPolicy.Default` are the same. The augmenters apply the same checks.
  - Each timestamp may now cost OCSP/CRL requests for the TSA chain, and a TSA whose certificate has expired, is
    revoked or has no reachable revocation data is refused where it was accepted.
  - The revocation check needs the TSA chain up to its root. When the token does not carry the root and no trust
    anchor completes the chain, the issuers are found through the chain's AIA caIssuers, then in the system's root
    store (this trusts nothing: trust stays `Timestamp/ProspectiveCertificateChain`). A TSA under a private root that
    is in neither needs `WithTrustAnchors`, or the constraints lowered.
  - Profiles built on the default inherit the checks: AATL, Gov.br, the CLI's `default`, `strict`, `sandbox` and
    `tsl`. ICP-Brasil and IOFE already had them. eIDAS keeps `Timestamp/RevocationDataAvailable` at IGNORE, as before.
    The `minimal` presets (CLI, TestBench) turn them off, as their name says.
  - To go back, lower them in your policy:
    `SigningPolicy.Default.With("Timestamp/RevocationDataAvailable", new PolicyConstraint(ConstraintLevel.Ignore))`
    (or WARN to be told), likewise `Timestamp/NotRevoked` and `Timestamp/NotExpired`.
  - `Timestamp/ProspectiveCertificateChain` (the TSA chaining to a trust anchor) stays IGNORE.
- **A refused TSA certificate follows `SigningLevelFailureBehavior`** (#341). With `Throw` (the default) the
  operation still fails with the refusal's reason. With `ReturnLowerLevel` the refused timestamp is left out and the
  lower level is returned, with a `SignatureTimestampRefused` / `ArchiveTimestampRefused` warning: B-B when the
  signature timestamp is refused, B-LT when the archive timestamp is. The external signer is not called again. Until
  now these refusals always failed the operation.
  - `TimestampUntrusted` (a TSA other than `ExpectedTsaCertificate`, or one that does not chain to the anchors
    `Timestamp/ProspectiveCertificateChain` asks for) still fails the operation in both modes.
  - CAdES and XAdES archive timestamps now behave as PAdES: with `Throw` a refusal keeps its reason (it was
    `LevelNotAchievable`), and `TimestampUntrusted` is no longer downgraded.
  - A token without the TSA certificate is `TimestampInvalid` (it was `TimestampUntrusted`), unless an expected
    TSA was named.

## [0.17.0] - 2026-11-24

### Added

- **Envelope signers who sign outside their field** (ADR 0033 addendum): `EnvelopeSigner.SignsOutsideField`, for a
  signer whose tool makes its own signature field (the gov.br signer). Their field is kept, hidden; the first signature
  outside the envelope's fields whose certificate carries every identifier of theirs counts as theirs, in the reader,
  `CheckSigner` (turn) and the validator. `PdfEnvelopeReader.Read(pdf, readers)` reads with a profile's identity
  readers; `EnvelopeFieldInfo.SignatureField` names the field that holds the signature; `SigningErrorReason.EnvelopeFieldSignedOutside`
  (37) refuses signing that signer's field itself. Certification and the document lock are refused with such a signer.
  The CLI takes `--signer "…;outside"`.
- **An envelope's title**: `PdfEnvelopeBuilder.WithTitle` and `EnvelopeManifest.Title` (`"title"` in the manifest, optional:
  still version 1), the name shown to people; the CLI takes `envelope prepare --title`.

### Changed (Breaking)

- **`EnvelopeSigner.Placement` is optional** (`EnvelopePlacement?`, no longer `required`): a signer who signs outside
  their field needs none. Code that sets it compiles as before; code that reads it gets a nullable warning (an error
  with `TreatWarningsAsErrors`) and must handle `null`:

  ```csharp
  // 0.16.0
  var page = signer.Placement.Page;
  // 0.17.0
  var page = signer.Placement?.Page;   // null when signer.SignsOutsideField
  ```

## [0.16.0] - 2026-11-23

### Added

- **The Adobe Approved Trust List as a trust profile** (ADR 0031): `SimpleSign.Adobe.Aatl` (`AatlProfile`), and
  `--profile aatl` with the extension `SimpleSign.Adobe.Aatl.Cli`. It answers what most people outside a national
  framework ask — will Acrobat trust this signature? — and gives trust anchors and nothing else: no legal level.
  - Adobe's list — a signed PDF that embeds the identities — is downloaded at run time (`AatlSource` keeps it current,
    refuses a copy signed before the one served, keeps the last good one); it is not bundled. Its signature must cover
    the whole file and chain to the bundled Adobe Root CA G2, and nothing but the signature may be in its `/Contents`.
  - The anchors are the trusted roots the list does not remove. Half of them are trusted only for certain certificate
    policies, and refuse a signer certificate that asserts none of them, as Acrobat does: ICP-Brasil's root is there for
    A3 and A4 certificates only.
  - The `aatl` policies: validation with the signing-certificate reference at WARN (Acrobat signs
    `adbe.pkcs7.detached` without it), signing that requires the chain to reach an accepting anchor.
  - Not affiliated with or endorsed by Adobe. The list has no history: an authority taken out of it stops being
    trusted for earlier signatures too.
- **Any trusted list as a trust profile**: `TrustedListSource` and `TrustedListProfile` (`SimpleSign.XAdES`). An ETSI
  TS 119 612 list — a country's, an organization's — kept current (each copy checked against the operator's
  certificate, swapped in one step, cached, a copy with a lower sequence number refused) and made a `TrustProfile`: the
  default policies, the list as the only trust, the operating system's roots not trusted. The CLI has `--profile tsl`
  for the list of `--tsl` (with `--tsl-signer`), or the Sandbox's with `--sandbox`. Trust anchors only: no legal level.
- **`IConstrainedTrustAnchorProvider`** (`SimpleSign.Core`): a trust anchor provider that can refuse a chain that
  reached one of its anchors (`WhyRefused`). The PAdES, CAdES and XAdES validators and the checks made before signing
  ask it; the anchor nearest to the signer decides; a chain is not refused when another provider of the same profile
  gives the anchor without conditions (`WithTrustFrom` stays a union). `ValidationOptions.ConstrainedTrustAnchors` and
  `TrustProfile.ConstrainedTrustAnchors` carry them. The chain of a time-stamp's TSA is not asked about.
- **Claimed signer roles in PAdES**: `PadesSignerBuilder.WithSignerRole` / `WithSignerRoles` and the same on
  `DeferredSignerBuilder` write the roles in signer-attributes-v2 (ETSI EN 319 122-1 §5.2.6.1, claimedAttributes), as
  CAdES already did. `SignatureValidationResult.ClaimedRoles` and the inspector's `SignatureFieldInfo.ClaimedRoles` read
  them back. Adding a role to an ICP-Brasil PBAD signature (AD-RB to AD-RA) keeps it valid under SimpleSign's policy
  checks.
- **`CmsAttribute.SignerAttributesV2`** (`SimpleSign.Core`): the signer-attributes-v2 encoder (claimed roles,
  attribute certificates, signed assertions), public; CAdES now uses it (same bytes as before).
- **`ISignerIdentityReader`** (`SimpleSign.Core`): reads the identifiers of a type (`SignerIdentifierTypes`: CPF, CNPJ, RESPONSIBLE-CPF,
  NATURAL-PERSON-ID, LEGAL-PERSON-ID, EMAIL, SERIALNUMBER, ORGANIZATIONIDENTIFIER, CERT-SHA256) from a certificate, to check it is that of an expected signer.
  `DefaultSignerIdentityReader` reads the email (SubjectAltName rfc822Name, subject E=), the subject serialNumber and
  organizationIdentifier, the identifiers of a natural and a legal person in the form of ETSI EN 319 412-1 §5.1.3/§5.1.4
  (`NATURAL-PERSON-ID` such as `PNOBE-85010112345`, `LEGAL-PERSON-ID` such as `VATBE-0123456789`: European qualified
  certificates and others that follow the standard) and the SHA-256 of the certificate;
  `ICountryExtension.SignerIdentityReaders` (default: none) gives a framework's.
  `TrustProfile.SignerIdentityReaders` carries them (from `FromExtension`; `WithTrustFrom` adds the others').
  `BrazilSignerIdentityReader` (`SimpleSign.Brazil`) reads the CPF (2.16.76.1.3.1) and CNPJ (2.16.76.1.3.3) of
  ICP-Brasil and Gov.br certificates, and the CPF of the person responsible for an e-CNPJ (2.16.76.1.3.4) as
  `RESPONSIBLE-CPF`, a type of its own; `IcpBrasilExtension` and `GovBrExtension` return it.
- **`SigningErrorReason` values for the PDF signature envelope** (29–36): `EnvelopeFieldNotFound`,
  `EnvelopeFieldAlreadySigned`, `UnexpectedSigner`, `NotYourTurn`, `TimestampRequired`, `SeedValueViolated`,
  `LevelNotMet`, `EnvelopeTampered`. Nothing raises them yet.
- **`PdfEmbeddedFiles.Read`** (`SimpleSign.PAdES`): the files embedded in a PDF (the catalog's `/Names /EmbeddedFiles`
  name tree), decoded. A file larger than 64 MB decoded, more than 1024 files, an unsupported filter or an encrypted
  document is refused. Each `PdfEmbeddedFile` also says what the document declares about it: `IsAssociated` (its file
  specification is in the catalog's `/AF`, ISO 32000-2 §14.13, as PDF/A-3 asks), `Relationship` (`/AFRelationship`),
  `Description` (`/Desc`), `MediaType` (the stream's `/Subtype`, `application/json` for `/application#2Fjson`), and
  `Size`, `CreationDate` and `ModDate` from `/Params`.
- **A signature envelope inside the PDF** (ADR 0033, `SimpleSign.PAdES.Envelope`): several people sign the same PDF in
  turn, with no server; the PDF itself says who signs, in which order, where and at which level.
  - `PdfEnvelope.Prepare(pdf)…PrepareAsync()` writes, in one incremental update before any signature, a signature field
    per signer (`SimpleSign_1`…, empty, with seed values — time-stamp server, the certification asked of the first
    signer, digests, reasons; never `/Filter` nor `/SubFilter`, so ICP-Brasil's `PBAD.PAdES` stays free — and a
    `/Lock` that excludes the fields still to sign) and the manifest `simplesign-envelope.json`, an associated file
    (`/AF`, `/AFRelationship /Data`, `application/json`). A signed, certified, encrypted, PDF/A-1 or PDF/A-4 (but A-4e)
    document, or one that holds an envelope, is refused; a PDF/A-2 document is declared PDF/A-3.
  - `PdfEnvelopeReader.Read`: the manifest, each field (placement, seed values, lock, signed, by whom, in which order,
    the roles claimed), the status (`Prepared`, `InProgress`, `Completed`, `Inconsistent` with the problems), the next
    field.
  - `PdfEnvelope.CheckSigner`, before the PIN: the field, the turn, and every identifier of the signer read from the
    certificate by the profile's identity readers — matched, mismatched, or not verifiable (refused).
  - `WithEnvelopeField` on `PadesSignerBuilder` and `DeferredSignerBuilder`: those checks, then the field's seed values
    and level against how the signature is configured (the level is checked, never applied); the manifest's role is
    claimed in signer-attributes-v2. The `SigningErrorReason` values 29–36 are raised.
  - `PdfEnvelopeValidator` / `PdfEnvelopeReport`: each field signed, valid, by its signer, at its level, in order, the
    manifest unchanged; `ToJson()`.
  - `EnvelopeLevel` (`any`, `pades-b`…`pades-lta`), and `IcpBrasilEnvelopeLevels.AdRb` / `AdRt` (`SimpleSign.Brazil.IcpBrasil`).
  - CLI: `simplesign envelope prepare|status`, `sign --envelope-field`, `validate --envelope`; a framework's levels come
    with its extension (`ICliExtension.EnvelopeLevels`, the Brazil extension's `icp-ad-rb` and `icp-ad-rt`).
  - TestBench: an Envelope tab (prepare, sign each field with the Sandbox's certificates, validate).
  - Checked by qpdf and pyHanko (the certified first signature's later revisions are acceptable form filling) and by
    veraPDF (PDF/A-3b); see `docs/articles/envelope.md`.

### Changed

- **The PDF code is an object model** (ADR 0032, accepted), internal: `SimpleSign.PAdES.Pdf.Model` reads a PDF through
  its cross-reference (objects, filters, revisions, the views of a revision), and `SimpleSign.PAdES.Pdf.Writing` writes
  incremental updates. Every reader and writer now uses it, and the scanning code they used is removed (some 7,000
  lines, `PdfStructureParser` among them); the public API keeps its shape. The intended changes of behaviour are
  listed under Fixed, and in the ADR with each difference that was explained before the old code went.
  - Stream filters: FlateDecode with the 50 MB limit, ASCII85Decode, ASCIIHexDecode, the PNG predictors (Average and
    Paeth too) and TIFF predictor 2; LZWDecode and RunLengthDecode are refused as unsupported.
  - Cross-reference and revisions: tables, streams and hybrid files (`/XRefStm`), object streams within a budget, a
    linearized file's two sections as one revision, objects found through the cross-reference by revision, and the
    cross-reference rebuilt from the object headers when it cannot be read. Objects in an object stream must be listed
    by a cross-reference stream (a table cannot list them): an object stream behind a table alone is not read.
  - Reading: the whole page tree with inherited attributes, the AcroForm (inline or not) and its field tree (fully
    qualified names, `/Lock`, `/SV`, widgets), name trees, the DSS, the signature dictionaries, the certification
    signature. The current reader lost tables with white-space before `xref` or `trailer`, lines ending with a lone CR,
    and the objects only a hybrid file's `/XRefStm` lists; it did not see fields inside object streams, DSS arrays
    written as references or without a space (`/Certs[`), nor an indirect `/VRI`; it read `/Name` from a nested
    `/Prop_Build`; and it looked for pages in the root's `/Kids` only.
  - Writing: a serializer, a patch that changes some entries of a dictionary and keeps every other byte (CRLF
    included), and the incremental update; the appearance renderer gives its objects one by one.
- **A PDF signature that declares an ICP-Brasil signature policy (AD-RB, AD-RT, AD-RC, AD-RA) and breaks it is no
  longer valid**: INDETERMINATE (SIG_CONSTRAINTS_FAILURE), through the new `SignatureConstraints/PolicyRules`
  constraint, instead of TOTAL-PASSED with the broken rules among the warnings. That covers a wrong `sigPolicyHash`, a
  policy used outside its period, a signed attribute the policy mandates missing (the ESS signing-certificate-v2 of
  DOC-ICP-15.03), a PAdES policy without the PBAD.PAdES SubFilter, AD-RT and above without a signature timestamp. The
  chain stays trusted: it is not a chain failure. A signature that declares no policy, or one outside ICP-Brasil, is not
  concerned, and a policy outside the embedded LPA (`Unknown`) still only warns. New: `ChainValidationResult.SignaturePolicyErrors`,
  the rules of the declared policy a chain validation provider found broken (empty: all met; null: not checked), and
  `PolicyRules` in the validation policy, FAIL in `ValidationPolicy.Default` and `IcpBrasilPolicies.Validation` (WARN
  brings back the old outcome). A SimpleSign element: DSS has none, so the TestBench leaves it out of the policy it sends
  to DSS. `CadesSignatureValidator` and `XadesSignatureValidator` apply it too, under a profile whose chain validation
  checks policies (ICP-Brasil's): new `IChainValidationProvider.CheckSignaturePolicy` (default: null, not checked), the
  policy verdict without validating the chain, and `ChainValidationContext.Xml` (`XmlSignatureFacts`: the
  SignaturePolicyIdentifier, signing time and signature time-stamp of a XAdES signature). For XAdES the ICP-Brasil
  provider checks the hash, period, signature timestamp, format and root, not the XML PA's attribute rules.

### Fixed

- **A signature field with a `/Lock` is signed with the FieldMDP reference it asks for** (ISO 32000-1 §12.7.4.5,
  §12.8.2.4): the signature dictionary's `/Reference` gets a FieldMDP transform with the lock's `/Action`, `/Fields`
  (and, from PDF 2.0, `/P`), after the DocMDP one when certifying. Before, the lock was left out of the signature, so a
  reader could not enforce it from the signature. A field without a lock is signed byte for byte as before.

- **Augmenting a co-signed CAdES signature kept only one signer**: `CmsSignatureBuilder.AddUnsignedAttributes` and
  `TimestampClient.EmbedTimestampInCms` read the first SignerInfo of the SignedData and wrote back a SignerInfos SET
  holding that one, so `CadesAugmenter` on a CMS made with `CadesSigner.CoSign` dropped every co-signer — or threw
  `AsnContentException` when the SignerInfos, written in signing order, were not in DER's sort order. Both now keep
  every SignerInfo octet for octet, in signing order (as `CadesSigner.CoSign` writes them), and add to the one asked
  for: new overloads take its index (`AddUnsignedAttributes(cms, attributes, signerIndex)`,
  `EmbedTimestampInCms(cms, token, signerIndex)`); without one, the first, as before. `CadesAugmenter` raises one
  signer, the first by default or the one `ForSigner(index)` names (new), each with its own signature and
  archive-time-stamp-v3; to raise them all, augment each in turn. `CadesAugmenter.LevelOf(cms, signerIndex)` (new)
  gives a signer's level, and a signer without a signature-time-stamp is now at B-B even when the SignedData holds
  validation data (it was B-LT, so a co-signer's revocation data made another signer skip B-T).
  `CmsSignatureBuilder.AddValidationMaterial` already kept every SignerInfo.
- **A co-signed CAdES B-LTA: each archive-time-stamp-v3 is about its own SignerInfo** (ETSI EN 319 122-1 §5.5.3). Once
  `CadesSigner.CoSign` had added a second SignerInfo, `CadesSignatureValidator` rebuilt the archive time-stamp's input
  from every SignerInfo at once — all their signature fields in the message imprint, all their unsigned attributes in
  the ATS-hash-index-v3 — so the first signer's archive time-stamp no longer validated, and the second's was not
  checked at all. Each SignerInfo's archive-time-stamp-v3 is now checked against that SignerInfo alone (`ValidateAll`
  checks every co-signer's), and a SignedData whose SignerInfos are in signing order rather than DER order is read.
  The ATS-hash-index-v3 is checked as the standard and the ETSI checker check it: every certificate, revocation value
  and unsigned attribute it lists must still be present. A value added after the time-stamp (the co-signer's
  certificate, for example) no longer makes it fail; that value is just not covered by the time-stamp. Signatures made
  before this fix were already correct, because co-signing leaves the existing SignerInfo byte-identical.
- **A new signature field is written through the PDF object model** (ADR 0032): the catalog, the AcroForm, the page
  and the document information are the objects the cross-reference lists, wherever they are, so signing no longer:
  - names the field after a count of `/FT /Sig` in the file's text, which gave a name another field already had (20
    of the golden test's cases); the name is `Signature` and one more than the form's fields, the first one free;
  - writes `/Rect` and an `/AP` that points to no object when there is no page to draw the appearance on;
  - draws on the file's first `/Type /Page`, or misses page N of a nested page tree (the signature then went
    invisible), instead of the page tree's page;
  - places an automatic stamp after every copy of the visible signatures in the file;
  - rebuilds the AcroForm with the value of `/Type /AcroForm` as a key, loses its fields when the catalog is in an
    object stream, or rewrites an older copy of the catalog, AcroForm or page;
  - turns the CRLF line ends of the catalog, the page or the document information into LF.

  The appearance renderer gives its objects one by one instead of bytes searched for `endobj`. Elsewhere the update
  is the same, byte for byte: 415 of the 660 cases of the golden test (every document of the writers' corpus,
  invisible, named, visible, certifying, with document information).
- **Signing an existing signature field finds it in the field tree** (`ExistingFieldName`, ADR 0032): the field is
  looked for by its fully qualified name (`Parent.Child`), else its `/T`, through the PDF object model, so a field
  written `/FT/Sig` (no space), one inside an object stream, or one that inherits `/FT` from its parent is found
  (each was "not found"). A visible signature of a field whose widget is a kid of its own is drawn on the widget's
  rectangle (it was refused for want of one). The field keeps its CRLF line ends. Elsewhere the update is the same,
  byte for byte: 29 of the 32 cases of the golden test the legacy writer could sign; the 3 others differ by the
  line ends only.
- **The DSS of B-LT and B-LTA (`LtvEmbedder`) is written through the PDF object model** (ADR 0032): the signatures,
  the existing DSS and the catalog are the objects the cross-reference lists, so the update no longer:
  - leaves out the VRI of a signature whose `/Contents<` is written without a space, is in an object stream, or is
    short (the text search looked for `/Contents <` and more than 1000 hex digits);
  - replaces a catalog it cannot find in the file (in an object stream) by one of `/Type` and `/DSS` only, losing the
    pages and the form;
  - removes, with the old `/DSS`, whatever followed it on its line (other keys, the catalog's `>>`);
  - rewrites an older copy of the catalog, or a stray one;
  - turns the catalog's CRLF line ends into LF.

  An existing `/DSS` is now set where it is. A document without a catalog is refused with `PdfStructureException`.
  Elsewhere the update is the same, byte for byte: 66 of the 112 documents of the golden test.
- **The document timestamp (B-LTA, `DocTimeStampWriter`) is written through the PDF object model** (ADR 0032): the
  catalog, the AcroForm and the first page are the objects the cross-reference lists, so the update no longer:
  - rewrites an older copy of the page, or a stray one, left in the file, dropping the `/Annots` the current page has
    (the widgets of the earlier signatures);
  - loses the existing fields and AcroForm entries when the catalog is in an object stream, or when an inline
    AcroForm's `/Fields` is a reference;
  - writes the value of `/Type /AcroForm` as a key of its own in the AcroForm it rebuilds;
  - ends the catalog it writes at `endobj` with the next object, or `xref`, straight after;
  - takes the first `/Type /Page` of the file for the first page, instead of the page tree's first page;
  - turns the page's CRLF line ends into LF.

  A document without a catalog is refused with `PdfStructureException` before the TSA is asked. Elsewhere the update
  is the same, byte for byte: 58 of the 110 documents of the golden test.
- **Certifying into an existing signature field of a document whose AcroForm is inline kept the form**: the catalog
  was rewritten with a reference to an AcroForm object that was never written, so the document lost its form (viewers
  showed no field, and the field's name was lost). The catalog now keeps its inline AcroForm, without a stale `/Perms`.
- **What changed after a signature is compared object by object** (ADR 0032): the revision a signature covers is the
  file up to the end of its byte range, read as a document, and its objects are compared with the final ones
  semantically. A page written again with its keys in another order, other spacing or `612.0` for `612` is no longer
  reported as changed, nor is an object number the signed revision did not list (reused after a cross-reference
  stream); a field name with escapes or in UTF-16 is decoded in the messages (it read `þÿ S i g n …`). The messages
  are otherwise the same.
- **Signature fields are read through the cross-reference** (`PdfStructureReader.ReadSignatureFieldsAsync`, and with it
  validation, inspection and `PadesExtractor`): a signature whose field is inside an object stream has its field name
  (it was `Signature_N`); a signature dictionary written again in a later revision is reported once, not once per
  copy; a file is refused as encrypted only when its trailer says so. The order is still the file's, the CMS still the
  one the byte range leaves out, and the name still the field's partial name. Inspection reads the document once.
- **The DSS is read wherever it is written**: a `/VRI` written as its own object (as most signers write it), DSS
  arrays written as references or without a space (`/Certs[`), inline VRI entries, and a DSS or catalog inside an
  object stream were not read; validation now gets each signature's VRI data, and inspection no longer reports such a
  VRI as malformed. The VRI's own `/Type` is not counted as an entry.
- **Document facts come from the document's structure** (ADR 0032): the PDF/A level is what the catalog's
  `/Metadata` declares (a `pdfaid:part` elsewhere in the file no longer counts); a document is encrypted when its
  trailer has `/Encrypt` (the word in a content stream no longer counts); the DocMDP level is read from the
  certification signature's `/Reference` however it is spaced (`/TransformMethod/DocMDP` was missed), still 1 when `/P`
  is absent.
- **`PdfEmbeddedFiles.Read` reads what the cross-reference says**: an embedded file compressed with a predictor
  (`/DecodeParms`) or ASCIIHexDecode is decoded instead of refused; a file name without a byte order mark is decoded
  as PDFDocEncoding (it was Latin-1); a name tree node that its kids point back to is read once; a FlateDecode stream
  that is not zlib is refused as corrupt.
- **Text anchors find text drawn with a Type 0 font whose CIDFont is written inline** in `/DescendantFonts`: its
  widths were lost and the anchor's position drifted along the line.
- **A PDF text string with a UTF-8 byte order mark (PDF 2.0) is read as UTF-8**: the signature dictionary's `/Name`,
  `/Reason`, `/Location` and `/ContactInfo` written as `EF BB BF …` were decoded as PDFDocEncoding.
- **The augmenters check each time-stamp they obtain, as the signers do**: `PadesAugmenter`, `CadesAugmenter` and
  `XadesAugmenter` ignored `TimestampOptions.ExpectedTsaCertificate` and accepted a token from any TSA; such a token now
  throws `SigningException` with `SigningErrorReason.TimestampUntrusted`. New, on each augmenter: `WithSigningPolicy`
  (its `Timestamp` constraints: the TSA chains to a trust anchor, is valid at the genTime, is not revoked),
  `WithTrustAnchors` and `WithChainRevocationChecker`. Without them nothing else changes: the `Timestamp` constraints of
  `SigningPolicy.Default` are IGNORE.
- **The ICP-Brasil validation policy accepts a signature without a signing-certificate attribute, as VALIDAR does**:
  `IcpBrasilPolicies.Validation` (`--profile icp-brasil`, `--policy icp-brasil`) failed every `adbe.pkcs7.detached`
  signature without ESS signing-certificate-v2 (Adobe Reader, Gov.br's portal…) with INDETERMINATE /
  NO_SIGNING_CERTIFICATE_FOUND, where the ITI's VALIDAR approves them. `SigningCertificatePresent` and
  `CertDigestPresent` now only warn, as in `GovBrPolicies.Validation`; `CertDigestMatch` stays FAIL. A signature that
  declares an ICP-Brasil signature policy (AD-RB…) and lacks the attribute still shows that policy as `Invalid`.

### Tests

- **Golden snapshots of the PDF object model** (ADR 0032): what it reads from each document of the corpus (committed
  and generated) and what each writer writes (SHA-256 of the update, per framework) are snapshots, taken when they had
  been checked against the code they replaced; `SIMPLESIGN_UPDATE_SNAPSHOTS=1` rewrites them. They replace the parity
  harness and the golden tests against the legacy writers.

- **The ETSI conformance corpus has several signatures in one file, and each sample is validated by SimpleSign
  first.** Eight more samples (40 in all): a PDF with three signatures, a certified PDF signed again, two PDF
  signatures raised together to B-LTA, a B-LTA PDF signed again at B-LTA, a CAdES co-signed at B-T and at B-LTA,
  and an XML with two signatures at B-T and at B-LTA. `EtsiCorpusTests` now also checks, in CI, that every
  signature of every sample is intact and valid for SimpleSign's validators and that each sample holds the
  signatures it should. That check found `OfflinePki`'s leaf CRL dated a minute before the ECDSA signer it covers
  and its time-stamps dated 2024-01-01; both are dated now.

## [0.15.0] - 2026-11-19

### Fixed

- **Revocation data past its nextUpdate gives INDETERMINATE/TRY_LATER**, as EN 319 102-1 §5.2.5.4 and §5.2.6.4 1a)
  say, instead of CERTIFICATE_CHAIN_GENERAL_FAILURE as if there were none. Expired data still never counts: a
  certificate known only from it stays unknown, and it is not among the data used; what changes is that it is recorded
  and the failure of `RevocationDataAvailable` (and `AcceptableRevocationDataFound`) says when it expired. New:
  `ChainRevocationResult.ExpiredDataNextUpdate`, set when every certificate whose status is unknown had only expired
  data (`CheckAsync`, `CheckCurrentAsync`). PAdES, CAdES and XAdES alike; DSS, with `RevocationFreshness` at IGNORE,
  still accepts such a signature, a known difference (`docs/policies/compatibility.md`).

## [0.14.0] - 2026-11-19

### Added

- **A visible signature can be placed relative to a text of the document**: `SignatureAppearance.Anchor =
  new SignatureAnchor("Contratante") { OffsetY = 30 }` puts the stamp's lower-left corner 30pt above the start of
  "Contratante" (the left edge of its first letter, on its baseline), on the page where the text is, wherever it ends
  up. Offsets are positive right and up. When the text appears more than once, the last match is used; `Occurrence`
  picks another one (1 the first, -2 the one before the last), and `IgnoreCase` ignores case. When the text is not
  there, signing is refused with `SigningErrorReason.AnchorNotFound`. `SignatureAnchor.Locate(pdf)` gives where the
  stamp goes before signing. The library reads the page text itself: simple fonts (WinAnsi, MacRoman, Standard,
  `/Differences`, ToUnicode) and composite fonts with a ToUnicode map, text split across operators, form XObjects.
  CLI: `--anchor`, `--anchor-offset X,Y`, `--anchor-occurrence`, `--anchor-ignore-case`. TestBench: the anchor options
  on the Stamp page; dragging an anchored stamp changes its offsets.

- **The stamp's image can go beside the text instead of behind it**: `SignatureAppearance.BackgroundImagePosition`
  (`SignatureImagePosition`: `Behind`, the default and what it did until now, or `Left`, `Right`, `Top`, `Bottom`),
  so a seal or a handwritten signature does not cover the text. Beside the text the image keeps its aspect ratio and
  is as tall as the stamp; above or below it, as tall as the text. The QR code stays first, on the left. A computed
  stamp grows to hold the image. CLI: `--image-position`; TestBench: "Image position".

### Changed

- **The text beside a stamp's QR code keeps the proportion it has without one.** The QR code makes the stamp at
  least 80pt tall, and the text stayed at 7pt/6pt in its top corner. It is now enlarged to the stamp's height, as the
  text of a stamp without a QR code fills it (the computed width grows to match). In a fixed `Width` the text grows
  only as far as the width allows, and the QR code gets smaller (down to 40pt, placed as `VerticalAlignment` says)
  before the text is shrunk.

### Fixed

- **CLI: the trusted-list warnings go to stderr, so `--json` prints only JSON on stdout.** "TSL: … No anchor comes
  from it." (a list that cannot be read or is not signed by its operator, `--tsl-profile iofe`, or INDECOPI's list
  not downloaded under `--profile iofe`) and "LOTL: …" (a problem of the `--lotl` set, or the EU LOTL not read under
  `--profile eidas`) were printed on stdout, after the JSON of `validate`, `inspect` or `sign --json`, which then
  no longer parsed. The text is the same; only the stream changed. The TestBench's CLI engine reads the JSON from
  stdout alone and still shows both streams in the run.

- **A PDF signature whose SubFilter is not `ETSI.CAdES.detached` is no longer reported as PAdES baseline.** EN 319
  142-1 allows only that SubFilter in a baseline signature; the ETSI Signatures Conformance Checker failed an
  `adbe.pkcs7.detached` signature that SimpleSign called B-T. `ConformanceDetector` (and so `simplesign inspect` and
  `validate`) now reports `CmsOnly` for `adbe.pkcs7.detached` and `PBAD.PAdES`, shown as "CMS (not PAdES baseline)".
  Signing with such a SubFilter adds the warning `SigningWarningCode.SubFilterNotBaseline`; `AchievedLevel` still
  tells what the signature holds, and `PadesAugmenter` still raises such a signature.

### Tests

- **The structure of SimpleSign's signatures is checked by ETSI's own conformance checker.**
  `SimpleSign.EtsiChecker.Tests` signs 32 PAdES, CAdES and XAdES samples offline: every baseline level, other keys
  and paddings, a counter-signature, an augmentation, an archive renewal and a two-phase signature. It sends each one
  to the [ETSI Signatures Conformance Checker](https://signatures-conformance-checker.etsi.org), which checks it
  against EN 319 142-1, EN 319 122-1 or EN 319 132-1. The checker needs an account, so the test runs by hand, not in
  CI. The reports are kept in `docs/conformance/etsi-checker`.

## [0.13.0] - 2026-11-17

### Added

- **CLI extensions: `simplesign extension install PACKAGE`.** A package installed into a CLI that is already there
  adds commands, trust profiles (`--profile`), signing and validation policies by name and trusted-list profiles
  (`--tsl-profile`). The contract is the new package `SimpleSign.Cli.Extensibility` (`ICliExtension`); an extension
  is a NuGet package with a `cli-extension/` folder (an `extension.json` manifest and the assemblies), extracted to
  `~/.simplesign/extensions/NAME` (`SIMPLESIGN_EXTENSIONS_DIR`). `extension list` shows what each adds and why one
  was not loaded; `extension remove NAME` removes it. `install` takes a package from nuget.org, from
  `--source <folder|https url>` or from a `.nupkg` file, shows its SHA-512 and does not verify a package signature:
  an extension is code that runs each time `simplesign` starts (ADR 0030, `docs/articles/cli-extensions.md`).
- **`SimpleSign.Peru.Iofe.Cli`, the first extension**: `--profile iofe`, the `iofe` and `iofe-agent` policies,
  and `--tsl-profile iofe`.
- **`SimpleSign.Brazil.Cli`, the extension of ICP-Brasil and Gov.br** (`simplesign extension install SimpleSign.Brazil.Cli`):
  `--profile icp-brasil` (with `--sandbox URL`, the Sandbox's root is one more AC Raiz) and `gov-br`, the `icp-brasil`
  and `govbr` policies, and
  - `simplesign brasil sign` (also `icp-brasil sign`): `simplesign sign`, every option of it, plus `--icp-policy`,
    `--aea` (the old `--brasil`, still accepted) with `--cpf` and `--institution-cnpj`, and `--health-document` with
    `--registration`. The Brazilian options go anywhere on the line.
  - `simplesign brasil timestamp verify`: a `.tst` whose authority must be an ICP-Brasil ACT.
  - In `validate`, `validate-dir` and `inspect`: the ICP-Brasil and Gov.br chain validation and roots, the Lei 14.063
    level, the certificate's data and the manifest of an advanced signature (`lei14063`, `brasil`, `manifest` in `--json`).
- **`SimpleSign.Europe.Eidas.Cli`, the extension of eIDAS**: `--profile eidas` and the `eidas` policies.
- **What an extension can add grew** (`SimpleSign.Cli.Extensibility`, still contract 1: the new members have defaults):
  - A command that runs the standard `sign` with options of its own: `CliExtensionContext.SignAsync(CliSignRequest)`
    (`Validate`, `Configure`, `ConfigureAppearance` over the `PadesSignerBuilder` and what `sign` read,
    `CliSignOptions`), and `ICliExtension.PassThroughCommands` so its options can be typed in any order.
  - `ConfigureServices`, `CreateChainValidationProviders` and `Annotate` (`CliSignatureFacts` →
    `CliSignatureAnnotation`): trust anchors and chain validation in every `validate`, a node in the tree and
    properties in the JSON of `validate` and `inspect`.
- **The CLI names the package to install** when a profile, a policy or an option belongs to an extension that is not
  there: `--profile icp-brasil` → `simplesign extension install SimpleSign.Brazil.Cli`.
- **`SigningErrorReason.TimestampInvalid`**: a time-stamp obtained while signing that fails its own checks (the
  authority's signature, the message imprint, the nonce, its structure). `TimestampException.ReasonOf` and two
  constructors with a reason go with it.
- **`Pkcs11Signer.KeyProtection`** (`Pkcs11KeyProtection`): whether the driver reports the signing key as sensitive,
  extractable, generated on the token, and whether the slot is hardware; `IsConfinedToToken` to refuse a key that can
  leave its token. Also `TokenManufacturer`, `TokenModel` and `TokenSerialNumber`.
- **`IofePolicies.AgentSigning` and `IofePolicies.AgentValidation`**: the IOFE policies of an automated agent
  (nonRepudiation required), until now a one-line adjustment in the documentation.

### Changed (Breaking)

- **The CLI no longer comes with IOFE (Peru): it is an extension.**
  - *Before:* `--profile iofe`, `--signing-policy iofe`, `--policy iofe`, `policy export --preset iofe` and
    `--tsl-profile iofe` worked in every `simplesign`.
  - *After:* they need `simplesign extension install SimpleSign.Peru.Iofe.Cli`; without it the CLI says how to get
    it. Scripts that use the `iofe` names must install the extension first. The TestBench bundles it for the CLI it runs.
- **The CLI no longer comes with ICP-Brasil, Gov.br or eIDAS either: `SimpleSign.Cli` references no trust framework.**
  Its own profile is `sandbox`, its own policies `default`, `strict` and `minimal`.
  - *Before:* `--profile icp-brasil|gov-br|eidas`, the `icp-brasil`, `govbr` and `eidas` policies,
    `sign --icp-policy`, `sign --brasil --cpf …`, `sign --health-document … --registration …` and
    `timestamp verify --icp` worked in every `simplesign`; `validate` applied the ICP-Brasil and Gov.br chain
    validation and trusted their roots; its JSON always had `lei14063` and `brasil` (null for other signatures) and
    `inspect`'s had `manifest`.
  - *After:* install `SimpleSign.Brazil.Cli` and `SimpleSign.Europe.Eidas.Cli`. With the Brazilian extension the
    profiles, the policies and everything `validate` and `inspect` did are back as they were; the signing options
    moved to `simplesign brasil sign` (same options) and `timestamp verify --icp` to
    `simplesign brasil timestamp verify`. In `--json`, `lei14063`, `brasil` and `manifest` are now present only for a
    signature they apply to.
  - *What to change:* `simplesign sign … --icp-policy ad-rt` → `simplesign brasil sign … --icp-policy ad-rt`.
- **`sign` and `timestamp verify` refuse an option they do not have.** They used to drop it in silence
  (Spectre.Console.Cli's default); now `sign --icp-policy ad-rt` without the extension, or a mistyped option, is an
  error and nothing is signed.
- `sign`: `--auth-method`, `--signer-email`, `--institution`, `--commitment`, `--policy-oid` and `--policy-uri` are
  described as what they are (the signature's metadata), not as options of the Brazilian advanced signature.
- `SimpleSign.Cli.Extensibility` references `SimpleSign.PAdES`. `SimpleSign.Brazil` and `SimpleSign.Brazil.IcpBrasil`
  no longer open their internals to the CLI.
- **Repository layout** (ADR 0030; package, assembly and namespace names are the same):
  - `src/TrustFrameworks` is now `src/Extensions` (and `tests/unit/TrustFrameworks`, `tests/unit/Extensions`).
  - Everything of Peru/IOFE is under `src/Extensions/Peru/Iofe`: its packages, `docs/` (the article that was
    `docs/articles/iofe.md`), `playbooks/` (`indecopi-checklist.md`, `indecopi-guia-v4.json`,
    which were in `docs/playbooks/`) and `tools/indecopi.py` (which was in `tools/playbooks/`).
  - Everything of Brazil is under `src/Extensions/Brazil`: the four packages, `docs/` (`icp-brasil.md` and
    `icp-brasil-validar-check.md`, which were in `docs/articles/`), `playbooks/` (`icp-brasil-pades.json`,
    `govbr-pades.json`, which were in `docs/playbooks/`) and `tools/update-icp-intermediates.sh` (which was in `scripts/`).
  - Everything of eIDAS is under `src/Extensions/Europe/Eidas`: the two packages, `docs/eidas.md` (which was in
    `docs/articles/`), `playbooks/` (`eidas-checklist.md`, `eidas-baseline.json`, which were in `docs/playbooks/`) and
    `tools/eidas.py` (which was in `tools/playbooks/`).
  - `src/Extensions/CliExtension.targets`: what makes a project a CLI extension, shared by the three.
  - The TestBench and the Sandbox, which are development tools, are under `src/Apps/Development` (and
    `tests/unit/Apps/Development`): `dotnet run --project src/Apps/Development/SimpleSign.Sandbox`. The TestBench
    bundles the three extensions for the CLI it runs and writes `simplesign brasil sign` for an ICP-Brasil policy.

### Removed

- `src/Apps/SimpleSign.Playbook`: a leftover web bundle nothing used (the playbooks run in the TestBench's Playbook tab).
- **`SimpleSign.Brazil.Fiscal`** (XML-DSig for NF-e, CT-e, MDF-e, NFS-e, eSocial, EFD-Reinf) and the CLI's
  `simplesign fiscal sign|validate`. The last version with them is 0.12.0.
- **`SimpleSign.Brazil.IcpBrasil.Xades`** (`XadesSignerBuilder.WithIcpBrasilPolicy`, `IcpBrasilXadesPolicyValidator`,
  `IcpBrasilXadesPolicies.RefreshAsync`). SimpleSign signs under the ICP-Brasil policies in PAdES and CAdES; a XAdES
  signature can still name an XML policy of the catalog with `WithSignaturePolicy`
  (`IcpBrasilSignaturePolicies.Current(policy, IcpBrasilPolicyFormat.Xades).ToReference()`), and
  `IcpBrasilPolicyValidator.Validate(…, IcpBrasilPolicyFormat.Xades)` checks its hash, period and time-stamp; the
  attribute rules of the XML PAs are no longer enforced. The TestBench's XAdES page lost the ICP-Brasil signature type.

### Fixed

- **PKCS#11: a process on macOS no longer crashes after the last signer of a driver is disposed.**
  `SimpleSign.Signers.Pkcs11` now keeps a driver loaded until the process ends.
  - *Before:* disposing the last `Pkcs11Signer` of a driver (or the end of `Pkcs11Signer.ListTokens`,
    so also `Pkcs11Drivers.FindTokensAsync`/`FindLibraryAsync` and `simplesign pkcs11 list`) called
    `C_Finalize` and unloaded the library. With SoftHSM2 and OpenSC on macOS the process later died
    with SIGSEGV in `_pthread_exit`: a thread that had called the driver exited and ran the cleanup of
    the state the driver's `libcrypto` kept for it, in memory that was no longer mapped. It depended
    on timing — typically a service or a test run that opened and closed several signers.
  - *After:* the library is never unloaded once it is known to be a PKCS#11 driver. Initialization
    still follows the signers: `C_Finalize` when the last one is disposed, `C_Initialize` again on the
    next use, so a token plugged in between two uses is still found. A driver whose `C_Initialize`
    fails stays loaded and is tried again on the next call. See
    [How long a driver stays loaded](docs/articles/pkcs11.md#how-long-a-driver-stays-loaded).

## [0.12.0] - 2026-11-16

### Added

- **Sandbox: CSC v2 credentials for any signer, and CSC failures.** `POST /api/csc/credentials`
  (`{ certificateId, credentialId?, scal?, multiSign? }`) gives a signer of the intermediate CA — a
  certificate issued with `POST /api/certificates/custom`, say a company seal — a credential of the
  simulated CSC v2 service, so a product that signs remotely sees its own certificate while the key
  stays in the Sandbox; `GET /api/csc/credentials` lists them, `/api/info` and the TestBench's CSC
  picker show them, and a reset removes them. A new failure, `csc` (`Down`: HTTP 503 on every call,
  `Slow`: `signatures/signHash` waits `cscDelayMs`, `WrongSignature`: it signs with another key), is
  switched like the others (`PATCH /api/faults`, the Sandbox control's Failures tab, a playbook
  step's `sandbox.csc`).
- **Detached XAdES over any file: `XadesSignerBuilder.WithDetachedBinary(mimeType)`** (and on
  `XadesDeferredSignerBuilder`). In the detached form the reference to the data has no transforms and
  digests the file's octets (W3C XMLDSig §4.4.3.1), so a PDF, an image or a ZIP can be signed; the
  AllDataObjectsTimeStamp covers the octets too, and the MIME type goes in DataObjectFormat.
  - *Before:* `WithForm(XadesForm.Detached)` parsed and canonicalized the data as XML, so a file that
    is not XML failed with a raw `XmlException` ("Data at the root level is invalid").
  - *After:* `WithDetachedBinary()` signs the bytes. Without it the detached data is still XML, and a
    non-XML file now fails with an `ArgumentException`. Validators need nothing new: the reference
    says how to digest the data.
  - From the CLI: `simplesign xades sign file.pdf --form detached --data-uri file.pdf --detached-binary`;
    in the TestBench, the "Any file (not XML)" option of the detached form.
- **A shared CRL cache for validation and for B-LT/B-LTA collection.**
  - `PdfSignatureValidator(provider, options, logger, trustAnchorProviders, chainValidationProviders,
    chainRevocationChecker, revocationCache)`: the signer chain's CRLs go through `revocationCache` and
    TSA chains through `chainRevocationChecker`. *Before:* each validator downloaded every CRL again and
    kept a private checker for TSA chains, even under DI. Under DI the registered
    `IChainRevocationChecker` now checks TSA chains.
  - `LongTermValidationOptions.RevocationCache`, `LtvEmbedder.RevocationCache` and
    `WithRevocationCache(cache)` on `PadesAugmenter`, `CadesAugmenter` and `XadesAugmenter`: CRLs
    collected for B-LT are remembered, and a cached CRL is embedded only when it was issued after the
    signature time-stamp's genTime and is still current (otherwise it is downloaded again). *Before:*
    the collection downloaded every CRL for every signature.
- **TestBench: an Augment tab** (Sign · Validate · Augment · Playbook). It raises a signed file
  (made on the Sign tab, a sample, or uploaded from any other product, with the data of a detached
  signature) to B-T, B-LT or B-LTA, or renews a B-LTA's archive time-stamp, through
  `PadesAugmenter` / `CadesAugmenter` / `XadesAugmenter`, with any TSA the Sign tab offers. The
  result shows the level before and after, is validated with the Validate tab's trust, and can be
  augmented again; Sign and Validate results gain an **Augment** button. A run of kind `augment`
  now carries `initialLevel` and its own C# and `simplesign augment` code, and its file is named
  after the level reached (`contract-b-lta.pdf`).
- **Playbooks: augmentation where it was missing.** `eidas-baseline` raises a QESig to B-LTA with
  the qualified TSA, to B-T with a non-qualified one, and renews it (checklist item T-4: the
  time-stamps an augmentation adds are qualified as those added at signing); `indecopi-guia-v4`
  raises a TSL-trusted signature to B-LTA with a TSA of the TSL (F-31, V-31). A new sample,
  `augment-external`, takes signatures made by another product (PDF, .p7m, detached .p7s with its
  content, XML) as inputs and raises each to B-LT, B-LTA and a renewal.
- **`CadesSignatureValidator(IHttpClientProvider, ValidationOptions?, ILogger?)` and
  `XadesSignatureValidator(IHttpClientProvider, ValidationOptions?, ILogger?)`**, as
  `PdfSignatureValidator` has: the revocation checks of `ValidateAsync` (signer and TSA chains) go
  through the provider's HTTP client and its `OutboundPolicy`.
  - *Before:* without a `chainRevocationChecker` both validators fetched CRLs and OCSP through
    `DefaultHttpClientProvider` with the default outbound policy, silently bypassing a proxy,
    `PrivateNetworkHosts` or `LoopbackOrigins` — CAdES B-LTA against a loopback Sandbox gave
    INDETERMINATE "revocation status could not be established" where PAdES passed.
  - *After:* pass the provider. The existing constructors are unchanged.

### Fixed

- **TestBench playbooks: a step whose file comes from a step skipped for a missing input is
  skipped too.** *Before:* a chain that starts from an upload (raise it to B-LT, then that file to
  B-LTA) showed every later step as failed ("Step … produced no file yet") when the input was
  empty. *After:* they are skipped with the same "Upload the file of input:…" message, and the
  preview names the input they wait for.
- **`new TimestampClient(HttpClient, TimestampOptions)` applies the outbound policy of
  `options.HttpClientProvider`.**
  - *Before:* the constructor left `OutboundPolicy` at `OutboundHttpPolicy.Default`; only
    `TimestampClient.Create(options, fallback)` took the provider's, so a TSA on a loopback origin
    the provider allowed was refused with "SSRF blocked".
  - *After:* the constructor takes the provider's policy, as `Create` does. Without a provider in
    the options nothing changes, and an `OutboundPolicy` set in an object initializer still wins.

### Changed

- **A trust profile no longer trusts the operating system's roots** (behaviour change for profile
  users: a safer default). `ValidationOptions { Profile = iofe }` — or `IcpBrasilProfile`,
  `GovBrProfile`, `EidasProfile`, any `TrustProfile` you build — now validates against the
  framework's anchors only, as INDECOPI's guide (item V-3) and every framework expect.
  - *Before:* `TrustSystemRoots` stayed `true` under a profile. Whenever the profile loaded no
    self-signed root (a list that names only issuing CAs, or one that could not be loaded) the chain
    was built in System mode, and a signer whose root is in the macOS/Windows store but not in the
    framework's list was trusted. The PAdES validator also ignored `TrustSystemRoots = false` in
    that case.
  - *After:* `ValidationOptions.TrustSystemRoots` defaults to the profile's new
    `TrustProfile.TrustSystemRoots` — `false` for a framework, `true` for `TrustProfile.Default` —
    and to `true` without a profile. A value set on the options still wins:
    `new ValidationOptions { Profile = iofe, TrustSystemRoots = true }` trusts both.
    `WithTrustFrom` adds the system's roots when one of the added profiles trusts them. The PAdES
    validator now builds chains with custom root trust whenever `TrustSystemRoots` is off, as the
    CAdES and XAdES validators already did.
  - The CLI follows: `validate`, `validate-dir`, `cades validate` and `xades validate` with a
    framework's `--profile` no longer trust the system's roots (as if `--no-system-roots` were
    given). `--trust-profile` alone keeps them.

### Added — Weekly cross-validation with the EU DSS in GitHub Actions

- **`interop-weekly.yml`** runs `DssCrossValidationTests` and `DssScenarioCrossValidationTests` every Monday (and on
  demand) against a Sandbox and the EU DSS 6.3, which CI never started, so they always skipped. The `.trx` and the
  DSS and Sandbox logs are uploaded as the `dss-cross-validation` artifact.
- **`dss-image.yml`** publishes `tools/dss` as `ghcr.io/eupassarin/simplesign-dss:6.3-<tree hash>` and `:6.3`.
- **`SIMPLESIGN_REQUIRE_DSS=true`** makes those tests fail when no DSS answers instead of skipping them.
- `tools/dss/Dockerfile` checks the SHA-256 of the DSS bundle it downloads (`DSS_SHA256`), pins its base images by
  digest, and resumes an interrupted download where it stopped (curl's `--retry` started over from the first byte).

## [0.11.1] - 2026-11-16

A packaging release: the only change to the libraries is that one of them is now published.

### Fixed

- **`SimpleSign.Europe.Eidas` is published.** The pack list in `.github/workflows/release.yml` is
  written by hand and the eIDAS package was never added to it, so 0.11.0 published 15 of the 16
  packable projects — `dotnet add package SimpleSign.Europe.Eidas`, which `README.md` documents,
  could not be satisfied. A new contract test (`ReleasePackagingContractTests`) fails when a
  packable project under `src/` is missing from the pack list, or has no `<Description>` or
  `PACKAGE.md`, so a new package cannot be left out again.
- The meta-package `SimpleSign` names `SimpleSign.Europe.Eidas`,
  `SimpleSign.Brazil.IcpBrasil.Xades` and `SimpleSign.Brazil.Fiscal` in its readme, next to the
  other packages.
- The release workflow's test step uses the same filter as the regular CI run
  (`Category!=Stress&Category!=VeraPdf&Category!=Interop`): the `VeraPdf` and `Interop` suites need
  veraPDF, qpdf, pyHanko, OpenSSL and xmlsec1, and have their own jobs on every push.

Every other package is unchanged from 0.11.0 apart from its version.

## [0.11.0] - 2026-11-15

The first release since 0.10.1 (2026-11-04), and a large one. **It contains breaking changes**: the
Brazilian packages were split and renamed, `SimpleSign.Pdf` was merged into `SimpleSign.PAdES`, and
`SimpleSign.HostSigner` was replaced by the SimpleSign Agent. See
[Changed (Breaking)](#changed-breaking) and the
[v0.10 → v0.11 migration guide](docs/articles/icp-brasil.md#upgrading-from-v010-to-v011).

### Highlights

- **Two-phase (deferred) signing in all three formats.** `CadesDeferredSigner` and
  `XadesDeferredSigner` join `DeferredSigner`, with co-signatures, countersignatures,
  `From(builder)` and content that can stay outside the session (ADR 0028).
- **Augmenting existing signatures.** `PadesAugmenter`, `CadesAugmenter` and `XadesAugmenter` raise
  a signed file to B-T, B-LT or B-LTA, and renew an archive time-stamp, without touching what is
  signed (ADR 0025).
- **ETSI EN 319 102-1 validation.** Trusted-list service history gives the trust anchors *at a time*
  (ADR 0026), and past signature validation gives a signature back its trust from a later archive
  time-stamp when its own TSA is no longer trusted (ADR 0027).
- **Configurable signing and validation policies** in SimpleSign's own JSON format, with a level per
  constraint, the ETSI TS 119 102-2 validation report and a readable HTML report (ADR 0023, 0024).
- **eIDAS (EU), a new package.** `SimpleSign.Europe.Eidas` takes its anchors from the EU list of
  trusted lists, and reports the **qualification** of a validated signature — QESig, QESeal,
  AdESig-QC… (ETSI TS 119 615) — beside the indication, which does not change.
- **IOFE (Peru) is complete.** `SimpleSign.Peru.Iofe` takes its anchors from INDECOPI's signed
  trusted list and keeps it current (`IofeTrustedListSource`), with the policies of INDECOPI's
  accreditation guide v4.0, its checklist, a playbook and an article.
- **Trust profiles.** `TrustProfile` is a whole trust framework as one value — anchors, chain rules
  and policies. `WithProfile(IcpBrasilProfile.Create())` on any builder, `--profile icp-brasil` on
  the CLI, a Profile menu in the TestBench.
- **Before you sign, and what you sign.** `SigningCertificateCheck` answers "will this certificate
  be accepted?" before asking for a PIN; `DataToSignInspector` says what a payload actually is;
  `AuditChain` exposes the audit hash chain for any store.
- **Observability.** An `ActivitySource` and a `Meter` named `SimpleSign` publish traces and metrics
  for signing, TSA, OCSP, CRL, trusted lists and validation (`SimpleSignTelemetry`).
- **Tooling.** The **Sandbox** is a test PKI on real HTTP/HTTPS/LDAP endpoints with failures you can
  switch on; the **TestBench** gained a Playbook tab that runs scripted steps against it and exports
  the evidence; the **Agent** replaces HostSigner. See [the apps](docs/articles/apps.md).

### Changed (Breaking)

#### `SimpleSign.Brasil` split into `SimpleSign.Brazil`, `.IcpBrasil` and `.GovBr`

`SimpleSign.Brasil` is discontinued. Each Brazilian hierarchy is now its own package, under
`src/TrustFrameworks/Brazil/`. `SimpleSign.Brazil.IcpBrasil` and `SimpleSign.Brazil.GovBr` depend on
the shared `SimpleSign.Brazil`, never on each other. Install the one you need, or both.

| Before | After |
|---|---|
| package `SimpleSign.Brasil` | `SimpleSign.Brazil.IcpBrasil` and/or `SimpleSign.Brazil.GovBr` (both pull in `SimpleSign.Brazil`) |
| package `SimpleSign.Brasil.Xades` | `SimpleSign.Brazil.IcpBrasil.Xades` |
| package `SimpleSign.Brasil.Fiscal` | `SimpleSign.Brazil.Fiscal` |
| `SimpleSign.Brasil` (`Cpf`, `Cnpj`, `Lei14063`) | `SimpleSign.Brazil` |
| `SimpleSign.Brasil.Signing` (manifest, `WithAdvancedSignature`) | `SimpleSign.Brazil.Signing` (`SignerBuilderBrasilExtensions` → `SignerBuilderBrazilExtensions`) |
| `SimpleSign.Brasil.Signing` (`IcpBrasilPadesOptions`, `WithIcpBrasilPolicy`, health documents) | `SimpleSign.Brazil.IcpBrasil` |
| `SimpleSign.Brasil.IcpBrasil` | `SimpleSign.Brazil.IcpBrasil` |
| `SimpleSign.Brasil.GovBr` | `SimpleSign.Brazil.GovBr` |
| `SimpleSign.Brasil.ValidarIti` | `SimpleSign.Brazil.ValidarIti` |
| `SimpleSign.Brasil.Xades` / `.Fiscal` | `SimpleSign.Brazil.IcpBrasil.Xades` / `SimpleSign.Brazil.Fiscal` |
| `new BrasilExtension(...)` | `new IcpBrasilExtension(...)` and `new GovBrExtension(...)`: pass both to accept both |
| `BrasilExtension.CreateValidator()` | `IcpBrasilExtension.CreateValidator()` / `GovBrExtension.CreateValidator()` |
| `BrasilExtensionOptions` (`AdditionalIcpRoots`) | `IcpBrasilExtensionOptions` (`AdditionalRoots`) and `GovBrExtensionOptions` |
| `services.AddSimpleSignBrasil()` | `services.AddSimpleSignIcpBrasil()` and/or `services.AddSimpleSignGovBr()` |

Behavior is unchanged: the same roots, chain rules, metadata (`BR.*`, `BR.Lei14063`) and log event
IDs. To validate both hierarchies:

```csharp
var validator = new PdfSignatureValidator(options, httpClient,
    countryExtensions: [new IcpBrasilExtension(), new GovBrExtension()]);
```

`HealthProfessionalInfo` and `HealthProfessionalCouncil` are gone; health documents moved into
`SimpleSign.Brazil.IcpBrasil`, and professional registrations are read with
`ExtractProfessionalRegistrations` / `ProfessionalRegistration` (see Fixed).

#### `SimpleSign.Pdf` merged into `SimpleSign.PAdES`

The PDF structure parser is now part of `SimpleSign.PAdES`; the `SimpleSign.Pdf` package is
discontinued and no longer published.

- Remove any `SimpleSign.Pdf` package reference; `SimpleSign.PAdES` contains the same types.
- **Namespaces renamed:** `SimpleSign.Pdf` → `SimpleSign.PAdES.Pdf`, and likewise
  `.Constants`, `.Enums` and `.Exceptions` (e.g. `using SimpleSign.PAdES.Pdf.Exceptions;`).
- Type names are unchanged (`PdfStructureReader`, `PdfSignatureField`, `PdfByteRange`,
  `PdfVersion`, `PdfALevel`, `PdfStructureException`, `EncryptedPdfException`, …).

#### `SimpleSign.Core.Constants.Oids`: one constant changed value, two were removed

- **`Oids.SignatureManifest` has a new value.** The Lei 14.063 manifest used `2.16.76.1.12.1.1`, the
  ITI's OID for the "prescrição de medicamento" document type; it now uses a SimpleSign UUID OID
  (`2.25.203506691189164941140958961231912791013`). The old value stays as
  `Oids.SignatureManifestLegacy`, and signatures made with it are still read. Because this is a
  `const`, code compiled against 0.10.1 keeps the old literal inlined until it is recompiled.
- **Removed:** `Oids.IcpBrasilSanHolderData` and `Oids.IcpBrasilSanCnpj`. Use the literal OIDs
  `2.16.76.1.3.1` and `2.16.76.1.3.3`, or let `IcpBrasilChainValidator` read them for you.

#### `SimpleSign.Brasil` no longer uses Core internals

`SimpleSign.Brazil`, `.Fiscal` and `.Xades` now build against the public API of Core, PAdES, CAdES
and XAdES only (no `InternalsVisibleTo`).

- **Now public**, for country extensions: `CrlEvaluator.Evaluate` / `ReadNextUpdate` and `CrlStatus`;
  `CrlClient.GetCrlUri` and `OcspClient.GetOcspUri`;
  `ResilientHttp.GetBytesAsync(HttpClient, Uri, …)` and `ResilientHttp.DefaultChainRetrievalTimeout`;
  `SignerCertificate` / `SignerChain` on `PadesSignerBuilder`, `CadesSignerBuilder` and
  `XadesSignerBuilder`.
- The ICP-Brasil and Gov.br log events (3110, 3113, 3210) moved from Core to `SimpleSign.Brazil`
  with the same event IDs.

#### `SimpleSign.HostSigner` removed

Replaced by **SimpleSign Agent** (`src/Apps/SimpleSign.Agent`), a cross-platform tray / menu-bar app.
The agent keeps the `/api/health`, `/api/certificates` and `/api/sign` contract. Its
`/api/sign-file`, `/api/inspect` and `/api/validate` endpoints, which took local file paths, are
**not** in the new agent.

#### `CadesValidationResult` and `XadesValidationResult` are now records

Both were `sealed class` and are now `sealed record`. Every member survives and both only gained
properties, but reference equality, `Equals` and `ToString` behave differently.

#### Validation and signing are stricter by default

- With the default validation policy, a SHA-1 or MD5 signature without a time-stamp proving it
  existed before the algorithm's limit, or a signing key under 2048 bits, is INDETERMINATE
  (`CryptoConstraintsFailureNoPoe`) instead of VALID with a warning.
- A chain whose CA certificate has no Subject Key Identifier
  (`CACertificate/SubjectKeyIdentifierPresent`, FAIL in every context) now makes the signature
  INDETERMINATE. Signatures from test or private PKIs that validated before may not validate now; a
  policy can lower the check to WARN.
- Signing refuses, by default, a certificate without the key usage extension or without
  digitalSignature/nonRepudiation, an RSA key under 2048 bits, and a chain with an expired
  certificate. `WithSigningPolicy(SigningPolicy.Minimal)` keeps the previous behaviour.
- `CrlClient.CheckCrlAsync(cert, url, ct)` without the issuer no longer reports "not revoked" from a
  CRL whose signature it cannot check; it throws `RevocationCheckException`. A revocation is still
  reported.
- `SigningPolicy.Strict` and `SigningPolicy.Minimal` are removed as presets: set `NotRevoked` /
  `RevocationDataAvailable` to FAIL, or the constraints to IGNORE.
- Validation policy files migrate by renaming the root `ConstraintsParameters` to
  `ValidationConstraints` and `eIDAS` to `TrustedLists`, and dropping the elements SimpleSign's
  format no longer has. The reader names each one; `docs/policies/compatibility.md` lists them.
- `XadesSignatureValidator.Validate(xml, anchors, null)` is now ambiguous between two overloads:
  drop the argument, name it (`originalData: null`) or cast the `null`.
- PFX private keys are loaded as non-exportable (`CertificateLoader`, and so the CLI's `--cert`).

### Added

#### Two-phase (deferred) signing, in all three formats (ADR 0028)

- `CadesDeferredSigner` and `XadesDeferredSigner`, with the shape of the PAdES `DeferredSigner`:
  `Document(...).WithCertificate(cert).WithSessionIntegrityKey(key)…PrepareAsync()` runs the signing
  policy and returns the bytes to sign (`DataToSign`: the DER signed attributes, or the canonical
  `ds:SignedInfo`) with a session; `Resume(sessionData, key)…CompleteAsync(rawSignature)` verifies
  the raw signature against the certificate, assembles the signature and finishes B-B to B-LTA, in
  the same process or another one.
- Every form: CAdES detached and attached; XAdES enveloped, enveloping and detached, with additional
  data objects. The deferred builders take every option of their one-call builder except
  `WithExternalSigner`; a contract test keeps them from falling behind.
- `CadesDeferredSigner.CoSign` / `CounterSign` and `XadesDeferredSigner.CounterSign` prepare a
  co-signature or countersignature for a key that is elsewhere.
- `DeferredSigner.From(PadesSignerBuilder)`, `CadesDeferredSigner.From(...)` and
  `XadesDeferredSigner.From(...)`: configure once, choose one call or two phases at the end.
- Content can stay out of the session, which then carries its SHA-256 instead:
  `WithContentOutsideSession()` → `WithContent(data)` (CAdES); `WithDetachedDataOutsideSession()` →
  `WithDetachedData` / `WithExternalData(uri, content)` (XAdES). Content that is not what phase one
  signed is refused.
- On the resumed builder: `WithTimestampOptions` (TSA credentials, mutual-TLS certificate, expected
  TSA certificate), `WithHttpClientProvider`, `WithSigningPolicy`, `WithTrustAnchors`,
  `WithChainRevocationChecker`, `WithAuditSink`, `WithLogger`, `WithOperationId`.
  `CompleteWithDetailsAsync` returns the achieved level and the warnings, in all three formats.
- The session is authenticated with HMAC-SHA256 over its stored bytes, so a session prepared by one
  version completes in another. New PAdES session fields (`OperationId`, `DssArtifacts`,
  `LongTermClockSkewSeconds`) are written only when used, so older sessions still complete.
- `DeferredSignerBuilder` (PAdES) gained the options of `PadesSignerBuilder`: `WithOperationId`,
  `WithPdfAPreservation`, `WithSignaturePolicy`, `WithCountryExtension`, `WithSigningTime`,
  `WithMetadata`, `WithDocumentInfo`, `WithDssArtifacts`, `WithFieldName`, `WithAppearance`,
  `AsCertification`, `WithExistingField`, `WithSubFilter`. Preparing now reads the document's PDF/A
  level and shapes the field for it. A country extension is code, not data: register it again on the
  resumed builder.
- `ToSigningRequest()` on the prepare results of the three formats returns the
  `ExternalSigningRequest` an `IExternalSigner` receives.
- The Brazilian builder extensions work on the two-phase builders (`WithAdvancedSignature`,
  `WithIcpBrasilPolicy` ×3 formats, `ResolveIcpBrasilPolicy`, `WithHealthDocument`).
- CLI: `--prepare` on `sign`, `cades sign` and `xades sign` (with `--session-key`, `--session`,
  `--to-sign`, `--content-outside-session`, `--detached-data-outside-session`); `deferred complete`
  finishes a session of any of the three formats.

#### Augmenting existing signatures (ADR 0025)

- `PadesAugmenter.Document(signedPdf)`, `CadesAugmenter.Signature(cms, detachedContent?)` and
  `XadesAugmenter.Document(signedXml, detachedData?)` raise a signed file to B-T, B-LT or B-LTA
  without touching what is signed; `RenewArchive()` adds a new archive (or document) time-stamp to a
  B-LTA. A level that cannot be reached throws `SigningException` (`LevelNotAchievable`).
  `CadesAugmenter.LevelOf` and `XadesAugmenter.LevelOf` report a signature's current level.
- CLI: `simplesign augment <file> --level BT|BLT|BLTA --tsa URL [--data] [--signature-id] [--renew] [--json]`.
- TestBench run kind `augment`, and playbook steps of kind `augment`.

#### ETSI EN 319 102-1: anchors at a time, and past signature validation (ADR 0026, ADR 0027)

- `TrustedList` reads each service's `StatusStartingTime` and `ServiceHistory`
  (`TrustedListService.StatusAt`) and gives `GetTrustAnchors(DateTimeOffset at)`. New
  `ITimedTrustAnchorProvider`, implemented by `TrustedList` and `TrustedListSet`.
- `ValidationOptions.TimedTrustAnchors`: when today's anchors do not trust a certificate, the PAdES,
  CAdES and XAdES validators use the anchors of the time-stamp's genTime (for its TSA) and of the
  signature's proof of existence (for the signer). A signature time-stamped before its CA's service
  was withdrawn stays valid. The CLI passes `--tsl` and `--lotl` lists this way.
- When the signature time-stamp is intact but its TSA is no longer trusted, a later trusted
  time-stamp over it gives it back its trust: the archive-time-stamp of CAdES, the ArchiveTimeStamp
  of XAdES, a later document time-stamp of PAdES. The earlier TSA's chain is built at the later
  token's time (EN 319 102-1 §5.6). A B-LTA whose signer and signature TSA both expired stays
  TOTAL_PASSED.

#### Signing and validation policies (ADR 0023, ADR 0024)

- `ValidationPolicy` and `SigningPolicy` (now in `SimpleSign.Core.Policies`) read and write JSON in
  SimpleSign's own format, one FAIL/WARN/INFORM/IGNORE level per constraint, with constraint ids as
  paths (`SignatureConstraints/BasicSignatureConstraints/SigningCertificate/KeyUsage`). Names outside
  the format are refused, pointing at `docs/policies/compatibility.md`. `PolicyCoverage` says what
  SimpleSign evaluates. **Every constraint of the format is now evaluated**, across the signature,
  countersignature, timestamp, revocation, cryptographic, model and trusted-list contexts, including
  the RFC 5280 certificate checks, the PDF revision checks (`DocMDP`, `FieldMDP`, `SigFieldLock`,
  `FormFillChanges`, `AnnotationChanges`, `UndefinedChanges`), `StructuralValidation` and
  `TLStructure`.
- Built-in presets: `default`, `strict`, `minimal`, `anchored`, `iofe`, `eidas`, `icp-brasil`
  (signing) and `default`, `strict`, `iofe`, `eidas`, `icp-brasil`, `govbr` (validation).
- `ValidationOptions` gained `Policy`, `Level` (`ValidationLevel`), `Verifier` (`VerifierOptions`:
  revocation strategy, now OCSP first everywhere, fallback, AIA, revocation of untrusted chains),
  `TrustedLists`, `PolicyProvider` (`IPolicyProvider`, the policy chosen by the signature policy OID)
  and `SignaturePolicyDocuments` (`ISignaturePolicyDocumentProvider`).
- Validation results gained `ValidationObjects` (the time-stamps and revocation data used, each with
  its own outcome) and `BestSignatureTime`.
- `ValidationReports`: the ETSI TS 119 102-2 validation report (XML), a simple report (JSON), and
  `ToHtml(entries, language)` — one readable HTML page in `en`, `pt` or `es`.
  `ValidationReports.ValidateEtsiXml` checks a report against its embedded schema (v1.2.1).
- `CryptographicSuite`: ETSI TS 119 322 cryptographic suites (JSON), globally or per context.
- JSON Schemas of the policy files (`docs/schemas/`, `GetJsonSchema()`, `simplesign policy schema`).
- Validation policy constraints for the EN 319 422 time-stamp profile: `Timestamp/AccuracyPresent`,
  `Timestamp/OrderingFalse` and `Timestamp/AcceptablePolicies`. Not in the default policy.
- CLI: `--policy`, `--policy-signer`, `--level`, `--revocation-strategy`, `--revocation-for-untrusted`,
  `--etsi-report`, `--simple-report`, `--html-report`, `--report-language`;
  `simplesign policy export|schema`.

#### Signing controls, an audit trail and the certificate pre-check

Every new signing check is off in `SigningPolicy.Default`, so signing is unchanged until a policy
turns it on.

- **Trust anchor before signing:** `SigningCertificate/ProspectiveCertificateChain` refuses a signing
  certificate that does not chain to a given anchor (`SigningErrorReason.UntrustedRoot`). Anchors
  come from `WithTrustAnchors(...)` on every builder, and on PAdES also from `WithCountryExtension`.
- **TSA checked while signing:** a `Timestamp` section of the signing policy, and
  `TimestampOptions.ExpectedTsaCertificate` / `ArchiveTimestampOptions.ExpectedTsaCertificate` to pin
  the TSA. A refusal is never downgraded by `SigningLevelFailureBehavior.ReturnLowerLevel`.
- **CRL without nextUpdate:** `SigningCertificate/CRLNextUpdatePresent` and
  `CACertificate/CRLNextUpdatePresent`.
- **`SigningCertificateCheck.EvaluateAsync(certificate, SigningCertificateCheckOptions)`** runs the
  checks the signers make — validity of the certificate and its chain, key usage, key and algorithms,
  chain to the trust anchors, revocation of the chain — *without signing*, and returns every finding
  with the `SigningErrorReason` a signer would refuse with. It never throws for a refused
  certificate, and uses the same code path as the signers. Call it before asking for a PIN.
- **Audit trail:** `ISignatureAuditSink` gets a `SignatureAuditEvent` for every signature made or
  refused. `JsonLinesAuditSink` writes a hash-chained JSON-lines file. **`AuditChain`**
  (`Canonicalize`, `Link`, `Append`, `Genesis`, `Follows`, `Verify`) exposes that content and
  SHA-256 chaining, so a database-backed sink produces the same chain and can be checked the same
  way. CLI: `--audit-log` and `simplesign audit verify`.

#### `DataToSignInspector`: what is about to be signed

- `DataToSignInspector.Inspect(data, certificate)` recognizes the two `ExternalSigningPayloadKind`s:
  DER CMS signed attributes (one `contentType`, one `messageDigest`, and a
  `signingCertificateV2`/`signingCertificate` that must name the given certificate) and a canonical
  XML-DSig `SignedInfo`. It returns the kind, the digests with their algorithm
  (`DataToSignDigest.ToShortString()` for a consent dialog) or the reason for refusing
  (`DataToSignRefusal`).

#### Traces and metrics (`SimpleSignTelemetry`)

- An `ActivitySource` and a `Meter` named `SimpleSign` (constants in
  `SimpleSign.Core.Diagnostics.SimpleSignTelemetry`): activities, counters and duration histograms
  for signing (format, requested/achieved level, outcome, reason — every signer, deferred included),
  TSA requests, OCSP requests, CRL fetches, trusted-list loading and validation. Tags hold no
  payload, certificate data, full URL or personal data, and nothing is measured when nobody listens.
  See [observability.md](docs/articles/observability.md).

#### Trusted lists

- `TrustedList` (`SimpleSign.XAdES.TrustedLists`): ETSI TS 119 612 and TS 102 231 v3 trusted lists,
  read after their XML signature is checked against the scheme operator's certificate; active CA and
  TSA services become trust anchors. `TrustedListSet` loads the lists of a LOTL, with per-list
  problems and a disk cache. `TrustedListInfo` / `ITrustedListInfoProvider` and the `TrustedLists`
  constraints (`TLFreshness`, `TLNotExpired`, `TLWellSigned`, `TLVersion`, `TLStructure`).
- `TrustedListOptions`: `SignerCertificates`, `ServiceTypes`, `ActiveStatuses`, `RejectExpired` and
  `ExcludedExtendedKeyUsages` (extended key usages that keep a certificate of a kept service from
  becoming a trust anchor; applied to end-entity certificates only).
- CLI: `--tsl`, `--tsl-signer`, `--tsl-profile`, `--lotl`, `--lotl-signer`, `--lotl-territory`.
- `DirectoryTrustAnchorProvider` (Core): trust anchors from a folder of certificates, optionally
  protected by a signed manifest.

#### eIDAS (EU) — `SimpleSign.Europe.Eidas` (ADR 0029)

- `EidasExtension` / `EidasProfile` (`eidas`): trust anchors from the EU list of trusted lists and
  its national lists, checked against the LOTL signers bundled with the package
  (`EidasExtension.LotlSigners`, fingerprints in its README), kept current by
  `EidasTrustedListSource` (`AddSimpleSignEidas`); `EidasPolicies.Signing` / `Validation`.
- **The qualification of a validated signature.** `EidasQualifier` (ETSI TS 119 615 and
  TS 119 172-4) gives QESig, QESeal, AdESig-QC, AdESeal-QC, AdESig, AdESeal (and `Indeterminate …`,
  `Not AdES`, `N/A`), and the qualification of each time-stamp (QTSA). `QcStatements` decodes
  QcCompliance, QcSSCD, QcType, QcCClegislation and QcPDS.
- Core: `ISignatureQualifier`, `SignatureQualification`, `ValidationOptions.SignatureQualifiers`
  (a profile's or a country extension's are added), `Qualification` on the PAdES, CAdES and XAdES
  results, `SignatureQuality` in the ETSI TS 119 102-2 report and `qualification` in the simple JSON
  and HTML reports. **The indication does not change** — qualification is reported beside it.
- Signing policy: `SigningCertificate/QcCompliance` and `QcSSCD`
  (`SigningErrorReason.CertificateNotQualified`).
- Trusted lists: `TrustedListService.Extensions` (Qualifications with their criteria,
  AdditionalServiceInformation, ExpiredCertsRevocationInfo; also per history entry,
  `InformationAt`), `TrustedListPointer.TslType`, `TrustedList.SchemeInformationUris`;
  `TrustedListSet` follows pivot LOTLs (`FollowPivots`, `LotlSigners`, `PivotsFollowed`).
- CLI: `--profile eidas` (with `--sandbox URL`, the Sandbox's LOTL) and the `eidas` presets;
  `validate` shows each signature's qualification, in text and `--json`.
- Sandbox: signers with QC statements (`qc-esign-qscd`, `qc-esign`, `qc-eseal-qscd`,
  `qc-esign-policy`), a CA/PKC service (`intermediate-pkc`, `pkc-esign`), a non-qualified TSA
  (`/tsa/non-qualified`), Qualifications and AdditionalServiceInformation on the CA/QC service, and
  LOTL faults (`lotl`: Expired, WrongSigner, Tampered).
- TestBench: EU (eIDAS) in the Profile menu, with the EU LOTL or the Sandbox's; the qualification on
  each result; the `eidas-baseline` playbook and
  [eidas-checklist.md](docs/playbooks/eidas-checklist.md).

#### Trust profiles (ADR 0029)

- `TrustProfile` (`SimpleSign.Core`): a trust framework as one value — its trust anchor providers,
  its chain validation and its signing and validation policies. `WithProfile(profile)` on every
  signer builder (PAdES, deferred, batch, CAdES, XAdES) and `ValidationOptions.Profile`; an explicit
  `WithSigningPolicy` / `Policy` wins. One profile sets the policies, `WithTrustFrom(...)` adds
  another's trust only. A profile that does not sign (Gov.br) is refused by `WithProfile`.
- The profiles live in their packages: `EidasProfile`, `IofeProfile.LoadAsync()`,
  `IcpBrasilProfile.Create()` and `GovBrProfile.Create()` (validation only).
- `IcpBrasilPolicies.Signing` / `.Validation` and `GovBrPolicies.Validation`, on the model of
  `IofePolicies`.
- CLI: `--profile <sandbox|iofe|icp-brasil|gov-br|eidas>`, `--trust-profile` (repeatable) and
  `--sandbox URL` on the signing, deferred and validate commands; `simplesign profiles` lists them.
  `--tsl-profile iofe` no longer needs `--tsl-signer`.
- Playbooks: a `policies` section declares adjusted policies (`base` + `set`), named `playbook:ID`
  in the steps.
- TestBench: Sign and Validate have a Profile menu (Default, Sandbox, Peru/IOFE with INDECOPI's real
  list or the Sandbox's, ICP-Brasil and, on Validate, Gov.br), plus "Also trust" for the other
  profiles' trust. It sets the policies, and on Sign ICP-Brasil replaces B-B…B-LTA with its
  signature policies AD-RB…AD-RA.

#### IOFE (Peru) — `SimpleSign.Peru.Iofe`

- `IofeExtension` takes its anchors from INDECOPI's signed trusted list, and `IofePolicies`
  (`Signing`, `Validation`) implement the *Guía de Acreditación de Aplicaciones de Software* v4.0.
  The package bundles the certificate INDECOPI signs its list with
  (`IofeExtension.IndecopiSigners`), so `IofeExtensionOptions` without `TrustedListSigners` works.
  `IofeProfile.LoadAsync()` gives the whole framework as one value.
- **`IofeTrustedListSource`** (`IofeExtension.LoadRefreshableAsync`, `new IofeExtension(source)`)
  reads the list again on demand (`RefreshAsync`) or on a schedule (`StartAutoRefresh`). Each copy is
  verified like the first and swapped in one step, so concurrent signers and validators see the old
  list or the new one. A copy that cannot be downloaded or verified, or with a lower sequence
  number, is refused (`RefreshFailed`) and the last good copy is served — from `CacheFile` after a
  restart, written atomically — until its NextUpdate passes, then no anchors. `Current` gives the
  sequence number, issue time, NextUpdate and SHA-256; `Changed` gives the services added and
  removed. It is an `ITimedTrustAnchorProvider` and `ITrustedListInfoProvider`.
- `services.AddSimpleSignIofe(options, refreshInterval)` registers it with a hosted service that
  reads the list when the host starts and every 6 hours by default.
- Tested against a copy of INDECOPI's real list (sequence 25) offline, and against the live list in
  an integration test: the list verifies, the five time-stamping services are anchors, and no
  end-entity code-signing certificate is.
- `docs/playbooks/indecopi-checklist.md` maps every item of annex B of the guide (sections 4.1–4.4)
  to the playbook step, test, or product responsibility that shows it; a test checks that every P
  item has a step and every step it names exists.
- [`docs/articles/iofe.md`](docs/articles/iofe.md) covers all of it; IOFE is ✅ in
  [conformance.md](docs/conformance.md).

#### More of the ETSI standards in CAdES and XAdES

CAdES (EN 319 122-1), on `CadesSignerBuilder`: `WithSignerLocation` (§5.2.5), `WithContentHints` and
`WithMimeType` (§5.2.4), `WithSignerRoles` / `WithSignerRole`, `WithAttributeCertificates` and
`WithSignedAssertions` (§5.2.6.1), `WithContentTimestamp` (§5.2.8), `WithSignaturePolicyStore`
(§5.2.10), `WithExtendedValidationData(CadesExtendedForm)` (RFC 5126: complete references,
escTimeStamp, values, archive-time-stamp v2), `CoSign` and `CounterSign`.

XAdES (EN 319 132-1), on `XadesSignerBuilder`: `WithSignatureProductionPlace` (§5.2.5),
`WithAttributeCertificates` and `WithSignedAssertions` (§5.2.6), `WithDataObjectsTimestamp`
(§5.2.8.1), `WithSignaturePolicyStore` (§5.2.10), `WithCanonicalization(XadesCanonicalization)`,
`WithAdditionalDataObject(XadesDataObject)` (embedded or external), `WithSigningCertificateForm`,
`WithExtendedValidationData(XadesExtendedForm)`, and `XadesSigner.CounterSign` (§5.2.7.2).

All formats: `LongTermValidationOptions.RevocationPreference` (`OcspFirst`, the default, or
`CrlFirst`) and `ClockSkewTolerance`; `ILtvEmbedder.EmbedLtvDataAsync(…, LongTermValidationOptions, …)`
so an injected embedder receives the signature's options; `SignaturePolicyStore`
(`SimpleSign.Core.Crypto`); `TimestampToken.CreateAsync` / `Verify` for standalone `.tst` files.

XAdES output follows the standard more closely: every signature has a `DataObjectFormat` for the
document (§6.3) and an `Id` on `ds:SignatureValue`; claimed roles are written in `SignerRoleV2`; a
countersignature is reported under `XadesValidationResult.CounterSignatures` rather than as another
signature of the document; and SignedInfo is canonicalized with the algorithm it declares.

#### Revocation, timestamps and outbound HTTP

- CRLs from `ldap://` and `ldaps://` distribution points (read-only LDAPv3 on the BCL), used when a
  certificate has no HTTP distribution point and `OutboundHttpPolicy.AllowLdap` is set (ADR 0021).
- `IRevocationCache` / `InMemoryRevocationCache`: CRLs kept until their nextUpdate.
  `IChainRevocationChecker` and `ChainRevocationChecker` are public in `SimpleSign.Core.Revocation`,
  with `WithChainRevocationChecker(...)` on the builders, and gained `CheckCurrentAsync`.
- `TimestampTsaChecks.TsaNameMatches` (RFC 3161 §2.4.2) and `CheckTsaRevocationAsync`. At signing
  time a token must be validly signed by a certificate with the critical, exclusive timeStamping EKU.
- `TimestampOptions.Authorization` (Basic/bearer), `ClientCertificate` (mutual TLS) and
  `tcp://host:port` endpoints (RFC 3161 §3.3); `TimestampOptions.DigiCert`, `Sectigo` and `FreeTsa`.
- `OutboundHttpPolicy.LoopbackOrigins` (services on this machine, by exact origin) and
  `PrivateNetworkHosts` (hosts allowed to resolve to RFC 1918 addresses, for split-DNS networks).
- New `SigningErrorReason` values: `CertificateRevoked`, `RevocationStatusUnknown`,
  `ChainCertificateNotValid`, `KeyUsageNotPermitted`, `AlgorithmNotPermitted`, `KeyTooWeak`.

#### Signers

- **`SimpleSign.Signers.Pkcs11`**: sign with A3 tokens, smartcards and HSMs through their PKCS#11
  driver (`Pkcs11Signer.Open`, `ListTokens`). Own minimal interop: no third-party dependencies, no
  `unsafe`, Native AOT compatible. `Pkcs11Drivers` catalogs the middlewares used in Brazil with their
  install paths per OS (`Known`, `DetectInstalled`, `FindTokensAsync`, `FindLibraryAsync`).
  **PIN warning flags** on `Pkcs11TokenInfo`: `IsPinCountLow`, `IsPinFinalTry`, `IsPinToBeChanged`
  and `IsUserPinInitialized`, read from `CK_TOKEN_INFO.flags` alongside `IsPinLocked`, so a user can
  be warned before a wrong PIN locks the token.
- **`SimpleSign.Signers.Cloud`**: `PscSigner`/`PscClient` for the ICP-Brasil PSC API (DOC-ICP-17.01)
  and `CscSigner`/`CscClient` for the Cloud Signature Consortium API v2 (SCAL 1/2, RSA, RSASSA-PSS,
  ECDSA). `LoopbackAuthorizationHandler` completes OAuth logins in the browser.

#### ICP-Brasil

- PAdES **AD-RC** and **AD-RA** (`WithIcpBrasilPolicy(policy, IcpBrasilPadesOptions)`), CAdES AD-RV,
  AD-RC and AD-RA, and the 45 XAdES XML policies. `ResolveIcpBrasilPolicy` returns the version that
  would be used; policy selection is root-aware.
- `IcpBrasilSignaturePolicies` embeds the ITI's LPA_PAdES and LPA_CAdES with `signPolicyHash`;
  `RefreshAsync` downloads and verifies a new LPA. `IcpBrasilPolicyRules` holds the rules of the 55
  CAdES/PAdES PAs. `IcpBrasilPolicyArtifacts.DownloadAsync` fetches the AD-RA artifacts.
- The ~176 bundled intermediate ACs for offline chain building, LCR disk cache, ACT timestamps, and
  `IcpBrasilCertificateData` with every DOC-ICP-04 SubjectAltName field.
- `SimpleSign.Brazil.Fiscal`: XMLDSig of NF-e/NFC-e, CT-e, MDF-e, events, NFS-e Nacional (DPS),
  eSocial and EFD-Reinf. CLI: `simplesign fiscal sign|validate`.
- `PdfSignatureSubFilter.PbadPades`, `PadesSignerBuilder.WithDssArtifacts` and `PdfDssArtifact`.

#### The apps

Four apps now ship beside the library. [apps.md](docs/articles/apps.md) says what each is for and
when to use which; each has its own article.

- **SimpleSign Sandbox** — a test PKI and its services on real endpoints: AIA, CRLs over HTTP,
  HTTPS and LDAP, an RFC 3161 TSA, OCSP and CSC v2, with failures to switch on, revocation, a
  request log and an admin API. It publishes trusted lists in both the TS 119 612 and INDECOPI
  TS 102 231 v3 layouts, and offers TSAs that are expired, revoked, short-lived, clock-shifted,
  wrongly named or without accuracy, a SHA-1 intermediate CA, signers without KeyUsage and CRLs
  without nextUpdate. `POST /api/certificates/custom` issues a signer with a subject you choose.
  It is **API only**; its UI is the TestBench's Sandbox control.
- **SimpleSign TestBench** — one local web app for the three formats, where every option names the
  clause that defines it. Sign, Validate and **Playbook** tasks; an engine switch that runs
  everything through the library *or* the CLI; panels for the policies, the standards reference, the
  environment, the Sandbox and EU DSS cross-validation; a Stamp drawer with a live preview.
- **The Playbook tab** loads a playbook (JSON, schema 2) written beforehand — sections of tagged
  steps — checks it against the connected Sandbox, and runs one step, a section or all of them,
  through the library, the CLI or both. It shows everything a step will do before it runs, keeps each
  step's latest result, and exports the evidence as an HTML page and a zip. It reports where the
  library and the CLI disagree ("Lib ≠ CLI") and where EU DSS disagrees. Every section and step
  says what it runs and why, and loading a playbook warns about a step without an objective. An
  input's `accept` is enforced on upload: the extension (or MIME type) must be listed, the content
  must match it (PDF, XML, CMS), and an empty file is refused. Bundled samples:
  `sandbox-basics`, `etsi-baseline`, `indecopi-guia-v4`, `icp-brasil-pades`, `govbr-pades` and
  `eidas-baseline`. They **complement** each other: a check every signer or validator makes
  whatever the policy is appears once, in `sandbox-basics` or `etsi-baseline` under the generic
  policies, and a framework playbook keeps only what its profile and policies decide differently
  (tests check each framework preset against the generic policies constraint by constraint).
- **SimpleSign Agent** — a cross-platform tray / menu-bar app (Avalonia) that web pages call to sign
  with the OS store or an A3 token, on `127.0.0.1:21590`, with per-site authorization, a consent
  dialog for every signature and the PIN asked by the app. It speaks `en-US`, `pt-BR` and `es-ES`.
  **Every trust framework is built in** — ICP-Brasil, Gov.br, IOFE (Peru) and eIDAS (EU) — and the
  user enables the ones they want in *Settings → Trust frameworks* (`enabledTrustFrameworks`). Only
  an enabled framework answers `GET /api/certificates?country=BR|PE|EU` (or
  `?trust=icp-brasil|govbr|iofe|eidas`, `?signingOnly=true`, `filterIcpBrasil`) and badges a
  certificate in the Overview; a disabled one answers 400 listing what is enabled. A new
  installation enables none, and an existing `settings.json` without the key keeps `icp-brasil` and
  `govbr`. IOFE's and eIDAS's trusted lists load in the background, are cached beside
  `settings.json` and refresh every six hours; while one cannot be read its filters answer 503
  rather than quietly returning fewer certificates. Certificates are listed with
  `SigningCertificateCheck`.
  - **Server-signed sign requests (opt-in).** With `signedRequestsRequired` and `signedRequestKeys`,
    `POST /api/sign` is answered only for a request carrying `signedRequest`: a JWS (RFC 7515;
    ES/RS/PS 256/384/512) binding the origin, the certificate thumbprint, the digest of every item,
    a five-minute expiry and a one-use `jti`. It is verified before the bytes are parsed and before
    the user is asked, and the consent dialog then shows the token's document name instead of the
    page's.
  - **Locked-down installations.** A machine-level `policy.json`
    (`$SIMPLESIGN_AGENT_POLICY`, `%ProgramData%\SimpleSign`,
    `/Library/Application Support/SimpleSign`, `/etc/simplesign`) fixes and locks the allowed
    origins, the signed-request mode and its keys, the enabled frameworks, the port and the PIN
    cache. A locked setting is read-only in the window; one that cannot be parsed makes the agent
    refuse every request instead of quietly dropping the lock.
  - **PIN warnings.** The PIN dialog shows the token's own flags before a wrong PIN can cost the
    card: last attempt (`CKF_USER_PIN_FINAL_TRY`), a wrong PIN since the last good one, and a PIN
    that must still be changed.
  - `Pkcs11Drivers` names the two middlewares used in Peru that it already found: Oberthur/IDEMIA
    AWP (AuthentIC WebPack), what RENIEC publishes for the DNIe, and Feitian ePass2003.
- **CLI** — `augment`, `sign-dir`, `deferred prepare|complete`, `cades sign|validate`,
  `xades sign|validate`, `timestamp create|verify`, `policy export|schema`, `audit verify`,
  `pkcs11 list|drivers`, `psc certificates`, `csc list`, `fiscal sign|validate` and `explain`, plus
  the signing options the library has, `--allow-origin` / `--allow-ldap` / `--tls-trust`, and
  `--json` on the signing commands.

#### Independent implementations read what SimpleSign writes (CI)

- `tests/integration/SimpleSign.Interop.Tests` has qpdf, pyHanko 0.37, OpenSSL 3 and xmlsec1 read
  SimpleSign's output, and SimpleSign read theirs. Each trusts only the tests' own root — no
  `-noverify`, no `--insecure`: qpdf `--check` on every PAdES variant (B-B, visible, B-T, B-LT,
  B-LTA, two signatures, certification, ECDSA) over both a cross-reference table and a
  cross-reference stream; pyHanko on the same files, with every signature, embedded time-stamp and
  document time-stamp intact, valid and trusted, and the later revisions classed as acceptable;
  pyHanko signing, SimpleSign validating and signing again, pyHanko validating both; OpenSSL
  `cms -verify` on `CadesSigner` output and `CadesSignatureValidator` on OpenSSL's `-cades` output;
  xmlsec1 `--verify` on `XadesSigner` output, enveloped, enveloping and detached. Each tool also has
  a control test where a broken file must be rejected.
- The CI job **Interop** installs the tools (pyHanko pinned in `tools/requirements.txt`) and runs
  them with `SIMPLESIGN_REQUIRE_INTEROP=true`, keeping rejected files as an artifact; the `Interop`
  category is left out of the other test runs.

#### PDF/A preservation, checked by veraPDF

- `tests/integration/SimpleSign.VeraPdf.Tests` signs the PDF/A-1b, 2b and 3b files of the veraPDF
  corpus (invisible, visible, twice, B-LTA) and requires veraPDF to find them still conforming
  (ADR 0014 §5); a control test breaks the widget's Print flag and requires veraPDF to report it.
  veraPDF runs from the `verapdf/cli` image pinned by digest, or from a local CLI named by
  `SIMPLESIGN_VERAPDF`; without either the tests skip. The CI job **PDF/A (veraPDF)** runs them on
  every push (`Category=VeraPdf`, left out of the other test runs) with
  `SIMPLESIGN_REQUIRE_VERAPDF=true`, keeping every rejected document and its report as an artifact.

#### The EU DSS / ETSI corpus, offline, in the regular run

- `SimpleSign.Integration.Tests` validates real signatures from other producers again
  (`Category=Integration`, no network): PAdES documents signed in BG, DE, FR, HU, ES and BE, plus
  the EU DSS CAdES and XAdES B-T/B-LT/B-LTA vectors, which had left the repository with
  `tests/interop`. `PdfSignatureValidatorCorpusTests`, `PdfSignatureInspectorCorpusTests`,
  `CadesSignatureValidatorCorpusTests` and `XadesSignatureValidatorCorpusTests` keep the old
  expectations (the modified `ATSHashIndexV3` and the copied XAdES archive time-stamp are
  rejected), and `EtsiCorpusManifestTests` checks every CAdES/XAdES file against the SHA-256 in
  `Fixtures/ades/manifest.json` (pinned EU DSS commit, LGPL-2.1). The Hungarian plugtest
  `Signature-P-HU_MIC-1.pdf`, which the parser used not to recognize, is now found by the inspector
  and verifies. Origin and licence:
  `tests/integration/SimpleSign.Integration.Tests/Fixtures/README.md`.

### Changed

- **CLI: an expired trusted list is judged by the policy.** `simplesign validate --tsl/--lotl` (and
  `validate-dir`, `cades validate`, `xades validate`) keep a trusted list whose NextUpdate has
  passed, with or without `--tsl-profile`: the policy's `TLNotExpired` judges it, as the library in
  the TestBench and EU DSS do.
  - *Before:* such a list gave `NO_CERTIFICATE_CHAIN_FOUND`.
  - *After:* with the default policy (`TLNotExpired` WARN) it gives TOTAL-PASSED with a warning; the
    `iofe` policy (FAIL) gives INDETERMINATE / TRY_LATER.
  - Signing is unchanged: an expired list gives no anchors.
- **`cades validate` and `xades validate` check every signature** (`ValidateAllAsync`), not only the
  first. `--json` adds `signatures`, one entry per signature with its `counterSignatures`; the exit
  code is 0 only when all are valid. With `--trust`, the operating system's roots stay trusted
  (`--no-system-roots` turns them off); before, `--trust` replaced them. `cades validate` no longer
  requires `--data` for an attached signature.
- **Trusted lists:** an expired LOTL is always refused, whatever `Services.RejectExpired` says — no
  constraint judges the LOTL itself. A list signer whose key the platform cannot load (a curve it
  does not support) now checks nothing instead of failing the whole `TrustedListSet` (found reading
  the real EU LOTL).
- ICP-Brasil PAdES signatures use `/Filter /PBAD_PAdES /SubFilter /PBAD.PAdES`, as the PAs mandate.
- DocMDP: only P=1 blocks further signatures; P=2 and P=3 documents can be signed again
  (ISO 32000-1 §12.8.2.2.2). Certifying a document that is already signed is refused.
- CAdES signatures always include the signing-certificate-v2 signed attribute (it was PAdES-only).
- `SimpleSign.XAdES` no longer depends on `SimpleSign.CAdES`; the shared LTV internals moved to Core.
- CLI: `--archival` requires `--tsa` (it silently produced B-B); `--icp-policy` rejects
  `--sub-filter`, `--ltv` and `--archival` (the policy sets them).
- `LoopbackAuthorizationHandler.OpenInSystemBrowser` starts `explorer.exe` with the URL as an
  argument on Windows instead of shell-executing the URL (CodeQL `cs/command-line-injection`), and
  only opens absolute http(s) URLs.
- The repository was reorganized into `src/Core`, `src/Formats`, `src/Signers`,
  `src/TrustFrameworks` and `src/Apps`, with `tests/unit/` mirroring it (ADR 0018). `samples/`,
  `bench/`, `interop/`, the fuzz harness, Stryker, the docfx site and the `simplesign-<rid>.zip` CLI
  archives are gone; install the CLI with `dotnet tool install -g SimpleSign.Cli`.

### Fixed

- **A visible signature on a page stored in an object stream.** Auto-positioning
  (`SignatureAppearance.Auto()`) read the page dictionary straight from the file bytes, so on a PDF
  whose page lives in a compressed object stream (ISO 32000 §7.5.7, what qpdf
  `--object-streams=generate` and many modern producers write) signing threw
  `ArgumentOutOfRangeException`. The page is now read from its object stream, as the `/Annots`
  update already did. Found by the interop tests above.
- **A visible signature no longer breaks PDF/A on a document without an RGB OutputIntent.** The
  stamp paints in DeviceRGB, which ISO 19005-2/3 §6.2.4.3 (and ISO 19005-1 §6.2.3.3) allows only
  with an RGB OutputIntent or a `/DefaultRGB` colour space; the veraPDF tests found it on the
  corpus file `PDF_A-3b-6-8-t02-pass-b.pdf`. On a PDF/A document the appearance now maps DeviceRGB
  to sRGB with `/DefaultRGB [/ICCBased …]` (and DeviceGray to `/DefaultGray` when a grayscale
  background image is drawn), backed by ICC profiles SimpleSign builds itself, so no third-party
  profile or licence is involved (ADR 0014 §5). It adds under 1 KB per visible signature on PDF/A
  documents; other documents get the same bytes as before.
- **PDF/A detection reads XMP attributes too.** `DetectPdfALevel` found
  `<pdfaid:part>3</pdfaid:part>` but not the equally valid `pdfaid:part="3"` on `rdf:Description`,
  so such a document was taken for one that is not PDF/A: `WithPdfAPreservation()` checked nothing
  and validation reported no PDF/A level. Both forms are read now.
- **`PdfAPreservationValidator` warns about a CMYK JPEG background image** on a PDF/A document.
  Such an image is embedded in DeviceCMYK, which conforms only when the document has a CMYK
  OutputIntent, and SimpleSign has no CMYK profile to map it to. It is a `Warning`, because the
  check does not read OutputIntents. `WithPdfAPreservation()` (one-call and deferred) now logs every
  warning issue as event 1006 at `LogLevel.Warning` and still signs; errors refuse the signature as
  before.
- **Validation no longer throws on Windows when the chain engine cannot process a certificate.**
  `XadesSignatureValidator` — and every validator that orders a signer chain — returned an
  exception instead of a result on Windows for some EU DSS XAdES signatures: the Windows chain
  engine throws `CryptographicException` ("An unknown chain building error occurred") where the
  other platforms return an unbuilt chain. Ordering the chain now falls back to issuer and subject
  names, and the name-constraint and policy-tree checks report the chain as not respected (never as
  passed) when the platform cannot evaluate it. Found by the restored EU DSS corpus tests.
- **The operating system checked revocation during validation.** The three validators built the
  platform `X509Chain` with `X509RevocationMode.Online` when revocation was on, so the OS fetched
  each CRL itself — outside `IHttpClientProvider` and its outbound HTTP policy (the SSRF guard,
  ADR 0020), with its own timeout (about 15 s per URL on Linux and Windows). The chain is now built
  with `NoCheck`; revocation is checked once, by `ValidateAsync`, through the library. The
  synchronous `Validate` no longer reports chain errors from that check either — as documented, it
  does not check revocation and says so in a warning.
- **CRL over LDAP when a host name has several addresses.** `LdapCrlClient` tried only the first
  address a name resolves to: `localhost` gives `::1` first, so a server listening on `127.0.0.1`
  only was never reached and the CRL was reported missing (`RevocationStatusUnknown`). It now tries
  each allowed address in turn, as an HTTP client does. `ChainRevocationChecker` also logs a failed
  CRL download (event 2519, with the reason) instead of failing silently.
- **PAdES accepted a signature under a revoked CA.** The validator checked online revocation for the
  signing certificate only, and the failed chain status was waived because the chain reaches its
  anchor. It now checks the CA certificates of the chain too, as CAdES and XAdES do.
- **Revocation sub-indications follow EN 319 102-1 §5.2.6:** a revoked signing certificate gives
  INDETERMINATE / `RevokedNoPoe` (no longer TOTAL_FAILED / `Revoked`) and PASSES when a proof of
  existence predates the revocation; a revoked CA gives INDETERMINATE / `RevokedCaNoPoe`. No
  revocation data, or none acceptable, gives `CertificateChainGeneralFailure`.
- **The B-LT/B-LTA DSS update overwrote the stamp's font object.** `LtvEmbedder` searched backwards
  for `"N 0 obj"` as plain text, so catalog `1 0 obj` matched `21 0 obj`: with a visible stamp the
  DSS revision wrote the font descriptor as the new catalog, losing the AcroForm and the signature
  field. It now uses `PdfStructureParser.FindObjectBytes`, which rejects suffix matches.
- **XAdES B-LTA was not recognized as LTA by other validators.** The `EncapsulatedTimeStamp` of
  `xades141:ArchiveTimeStamp` was written in the XAdES v1.4.1 namespace instead of v1.3.2, so EU DSS
  did not find the token. Signatures made by earlier versions are still read.
- **XAdES with an external ECDSA key never worked.** `WithExternalSigner` (and `CounterSign` with
  one) wrote the DER `SEQUENCE { r, s }` the external signer returns into `ds:SignatureValue`, which
  takes `r || s` (XMLDSig Core 1.1 §6.4.3), so signing failed its own read-back verification.
- **INDECOPI's real trusted list could not be loaded.** `TrustedList` now verifies lists whose
  `ds:Signature` element declares a namespace (INDECOPI's declares `xmlns:etsi` there): `SignedXml`
  left those declarations out of the canonical SignedInfo, so the list was always refused as "not
  signed by the scheme operator's certificate".
- **IOFE: timestamping authorities typed `unspecified`.** INDECOPI publishes some accredited TSAs as
  `Svctype/unspecified`, which `TrustedList` dropped by default, so their timestamps were refused
  under `IofePolicies.Signing`. `IofeExtension` now reads the list with
  `IofeExtension.DefaultListOptions`. `IofePolicies.Validation` also accepts a trusted list of
  version 3, which is what INDECOPI publishes.
- `PdfSignatureValidator` evaluates the TrustedLists constraints for the lists of
  `ValidationOptions.TrustedLists` too, not only for those of its trust anchor providers: an expired
  list passed to `simplesign validate --tsl/--lotl` validated as TOTAL-PASSED.
- A detached CAdES or XAdES signature validated without its data is INDETERMINATE /
  `SIGNED_DATA_NOT_FOUND`; the data's integrity is not judged without it.
- A time-stamp whose TSA could not be judged still counts for the order of the time-stamps, and a
  signing-certificate reference that is missing, repeated or mismatched is INDETERMINATE /
  `NO_SIGNING_CERTIFICATE_FOUND` (EN 319 102-1 §5.2.3), as in EU DSS.
- CAdES/XAdES synchronous `Validate` / `ValidateAll` never checked revocation, yet a TSA could show
  as trusted; with `CheckRevocation` on, the result now carries a warning saying so.
- `CadesSignatureValidator` and `XadesSignatureValidator` build the signer's chain with the
  certificates embedded in the signature, as they already did for the TSA; before, a signer under an
  intermediate CA was reported with `PartialChain`.
- CRLs served as PEM over HTTP are read (FreeTSA serves its CRL this way); CAdES/XAdES B-LT can be
  built when OCSP responses come from a delegated responder (RFC 6960 §4.2.2.2.1); CAdES/XAdES
  B-LTA send the TSA's credentials with the archive timestamp request too.
- CAdES: `WithExtendedValidationData` combined with B-LT or B-LTA, and SHA-3 imprints in the
  escTimeStamp and archive-time-stamp v2.
- `TimestampClient.EmbedTimestampInCms` wrapped the values of unsigned attributes already in the
  SignerInfo in a second SET; `TimestampToken.Verify` did not recognize SHA-3 message imprints.
- Strict signing no longer trusts a CRL cached before a revocation
  (`IChainRevocationChecker.CheckCurrentAsync`).
- HtmlToPdf: deeply nested HTML overflowed small thread stacks; layout now continues on a fresh
  thread-pool stack when it runs low.
- `AddSimpleSignIcpBrasil()` / `AddSimpleSignGovBr()` registered chain validators the container could
  not build (two ambiguous constructors), so resolving either one threw.
- **ICP-Brasil** (see the [migration guide](docs/articles/icp-brasil.md#upgrading-from-v010-to-v011)):
  professional registrations are read from `2.16.76.1.4.2.{council}` for all 16 councils instead of
  the e-CNPJ responsible person's fields; certificate types S1–S4 are policy types 101–104 (were
  11–14), with T3, T4, A CF-e-SAT and OM-BR added; `DetectPolicy(certificate)` is obsolete in favour
  of `IcpBrasilPolicyInfo.TryParse`; alphanumeric CNPJs (IN RFB 2.229/2024) are accepted; chains are
  validated at the trusted signature timestamp time with real revocation checks instead of an OS
  check at the current time that treated unknown revocation as success; only the Gov.br AC Raiz is a
  trust anchor; and `WithAdvancedSignature` no longer writes the signature-policy attribute twice.
- Log EventId 2401 was used by two different events; the PAdES one is now 2032.
- **CLI:** `simplesign validate --help` (and nine other help screens) crashed on unescaped
  Spectre.Console markup — a literal `[--preset NAME]` in the `--policy` and `--signing-policy`
  descriptions was parsed as a style tag.
- **CLI:** `validate --json` reported `"lei14063": "Simples"` for any valid signature outside the
  Brazilian framework, including Peruvian (IOFE) ones, and the human-readable tree printed a
  `Brasil: Lei 14.063` node for them. The level is now reported only for a signature validated under
  the Brazilian framework or carrying an AEA manifest.

### Dependencies

- Every package reference is now on **one version across the repository**. Notably
  `System.Security.Cryptography.Xml` moves 10.0.13 → **10.0.14** in the three packages that ship it
  (`SimpleSign.XAdES`, `SimpleSign.Brazil.Fiscal`, `SimpleSign.Brazil.IcpBrasil.Xades`), matching
  every other Microsoft package. Test-only: `Microsoft.NET.Test.Sdk` 18.5.1 → 18.11.0,
  `coverlet.collector` 10.0.1 → 10.1.0 and `xunit.runner.visualstudio` 3.1.5 → 4.0.1 (the current
  stable, already in use by two projects on the same xunit 2.9.3).
- No advisory affects any version in use: the full transitive closure (86 packages) was checked
  against NuGet's vulnerability database. Ten of them have advisories on record; none applies to
  the versions referenced here.

### Documentation

- New [apps.md](docs/articles/apps.md) (the CLI, Agent, TestBench and Sandbox, with screenshots),
  [iofe.md](docs/articles/iofe.md), [sandbox.md](docs/articles/sandbox.md),
  [playbook.md](docs/articles/playbook.md), [observability.md](docs/articles/observability.md) and
  [remote-signing.md](docs/articles/remote-signing.md).
- Augmentation and past signature validation are documented in
  [pades.md](docs/articles/pades.md), [cades-xades.md](docs/articles/cades-xades.md) and
  [inspection-validation.md](docs/articles/inspection-validation.md).
- Each app now has a README of its own next to its code (`src/Apps/*/README.md`): what it is, how
  to run it, its options and endpoints, pointing at the full article. The packable libraries keep
  `PACKAGE.md` as their NuGet readme.
- ADRs 0021–0029 (0029: trust profiles and signature qualification); `docs/playbooks/etsi-checklist.md`, `eidas-checklist.md` and `indecopi-checklist.md`;
  `docs/policies/compatibility.md`; `docs/schemas/`.
- `RELEASING.md` now states that while SimpleSign is on 0.x, breaking changes ship in a MINOR bump
  and `x.0.0` is reserved for 1.0.

## [0.10.1] - 2026-11-04

### Fixed

- **PDF reader: quadratic scan on hostile files.** Finding the signature dictionary for each
  `/ByteRange` marker searched backwards and rescanned the rest of the file for every `<<` it met.
  Thousands of unclosed dictionaries or markers made a 168 KB file take over 30 s (a denial of
  service on any service that validates uploads). Signature fields are now found in one linear
  pass, and the backward search used elsewhere stops at object and stream boundaries.
- **HtmlToPdf: quadratic hyphenation.** With `hyphens: auto`, choosing where to break a long word
  measured every candidate prefix on every line (13 s for a 17 KB page); it is now a binary search.
- **XAdES:** signing malformed XML threw a raw `XmlException`; it now throws `ArgumentException`
  (parameter `xmlData`, the parse error as inner exception), like a document without a root element.
- **Signature stamp:** the appearance content stream used the platform newline, so Windows and
  Unix produced different bytes for the same stamp; it now always uses LF.
- CAdES, XAdES and PAdES no longer create a new `HttpClient` for each embedded-revocation check.

### Added

- CLI: `validate --trust` and `validate-dir --trust` add your own root CA (PEM or DER) to the
  default roots, and `xades validate --data` validates detached XAdES signatures (documented
  before but missing).
- Fuzz harness: a built-in mutation fuzzer (`--mutate SECONDS`) that needs no AFL/libFuzzer, and
  `--input FILE` to reproduce a finding. `NullReferenceException`, `IndexOutOfRangeException`,
  `DivideByZeroException` and `OutOfMemoryException` are now reported as findings instead of
  being ignored. The weekly fuzz workflow had failed since it was added (it installed a
  non-existent `SharpFuzz.CommandTool` package); it now runs the mutation fuzzer on 11 targets.

### Tests

- 21 end-to-end CLI tests (validate with JSON, `--trust` and a tampered file; `validate-dir`;
  `inspect --json` and `--structure`; `html-to-pdf` with PDF/A; `explain`; CAdES and detached
  XAdES sign/validate). CLI tests that replace the global console now run serially.
- Regression tests for the fuzz findings; time bounds of the hostile-input tests relaxed so they
  do not flake under coverage instrumentation.

### Documentation

- README keeps only the v0.10.0 release notes. Fixed examples that did not compile against
  0.10.0 (`SignatureValidationResult.IsValid` → `Indication`, `DeclaredSignerName`), CLI examples
  with options that do not exist (`--timestamp`, `extract --output`, `explain --cert`), the
  ICP-Brasil validator example, missing `using` in the PAdES package readme, and test counts.

## [0.10.0] - 2026-11-04

### Changed (Breaking) — Signature Validation

See the [v0.9 → v0.10 migration guide](https://github.com/eupassarin/SimpleSign/blob/pre-cleanup/docs/migration/v0.9-to-v0.10.md).

- Made the three-state signature indication (`Valid`, `Invalid`, `Indeterminate`) the single
  overall result in the validation API, CLI, JSON output, HostSigner, and WebInspectSample.
  Removed the ambiguous `IsValid`/`valid` boolean for PAdES validation results.

### Improved

- NuGet polish: every package ships its own concise README (rendered on
  nuget.org), the shared package icon, and SourceLink-enabled portable PDBs,
  with symbol packages (.snupkg) published to NuGet.org alongside the main
  packages. Release builds are deterministic.

### Added — SimpleSign.HtmlToPdf

- **Fonts**: caller-supplied TrueType/OpenType fonts (`WithFont`/`WithFontFile`, with
  `FontVariant` for bold/italic faces, or CSS `@font-face`) embedded as Type0/CID fonts with
  ToUnicode maps, **subset** to the glyphs used and written once per document; `font-family`
  fallback lists; per-glyph fallback to other registered fonts; synthesized bold/italic.
- **CSS engine**: complex selectors (`>`, `+`, `~`, attribute operators, structural
  pseudo-classes, `:not()`), correct cascade (specificity, source order, `!important`),
  custom properties (`var()`), `currentColor`, `inherit`, `@media print`, `@page` (size and
  margins), `::before`/`::after` with `content` (strings, `attr()`), `font` and `list-style`
  shorthands, extended colors (all CSS named colors, alpha), presentational HTML attributes
  (`align`, `valign`, `bgcolor`, `width`, `border`, `cellpadding`, `cellspacing`, `<font>`).
- **Layout**: floats and `clear`, `position: relative/absolute/fixed` (fixed repeats on every
  page), `inline-block`, inline images, flexbox (wrap, grow/shrink with min-content, all
  `justify-content` modes), CSS grid (`fr`, `repeat()`, spans), `text-align: justify`,
  `text-indent`, baseline alignment of mixed font sizes, inline backgrounds, `margin: auto`
  centering, `box-sizing`, min/max sizes, percentage paddings, list markers for every common
  `list-style-type` (graphical bullets, `start`/`reversed`/`value`), `orphans`/`widows`,
  `break-*`/`page-break-inside: avoid`, headings kept with the next content, backgrounds and
  borders of boxes split across pages.
- **Tables**: any content inside cells (paragraphs, lists, images, nested tables), content-based
  column sizing (min/max-content, fixed and percentage widths, `<col>`), `border-collapse`,
  `border-spacing`, rowspan heights, captions, and **pagination** that never splits rows and
  repeats `<thead>` on each page (`<tfoot>` after the last row).
- **Rendering**: dashed/dotted/double borders, `border-radius`, borders drawn inside the box,
  linked images, `visibility: hidden`.
- **Images & resources**: full PNG decoding (palette, 1–16-bit, interlaced, alpha as soft
  masks), progressive and Adobe CMYK JPEGs; `WithBaseDirectory` (sandboxed to that folder) and
  `WithResourceLoader` for images, `<link rel="stylesheet">`, and fonts.
- **PDF/A-2b** via `WithPdfA()` (sRGB output intent, XMP metadata, embedded fonts only), document
  `/Lang` from `<html lang>` or `WithLanguage`, `<title>` as the default title, trailer `/ID`.
- CLI `html-to-pdf`: `--font`, `--base-dir` (defaults to the input folder), `--pdfa`,
  `--header`, `--footer`, `--landscape`; page size defaults to CSS `@page`.
- Fuzz targets `html` and `css` in `SimpleSign.Fuzz`.
- **Paint**: `background-image` (PNG, JPEG, SVG), linear/radial/repeating gradients as PDF shadings
  (translucent stops through soft masks), `background-size/position/repeat/origin/clip`, multiple
  layers, page-wide root background; `opacity`, alpha colors with real transparency, `box-shadow`
  (blur, spread, inset), `text-shadow`, `transform` + `transform-origin`, `mix-blend-mode`,
  `overflow: hidden` clipping.
- **CSS**: `calc()`, `min()`, `max()`, `clamp()`; CSS counters (`counter-reset/increment/set`,
  `counter()`, `counters()`); `@page` margin boxes with `counter(page)`/`counter(pages)` and
  `:first/:left/:right`; multi-column layout (`column-count/width/gap/rule/span`).
- **SVG**: inline `<svg>`, SVG images and backgrounds drawn as vectors (shapes, paths, text,
  gradients, clip paths, `use`/`symbol`).
- **International text**: OpenType shaping for embedded fonts (kerning, ligatures, marks, Arabic
  joining, Devanagari conjuncts; verified against HarfBuzz), bidirectional text (`dir`,
  `direction`, `text-align: start/end`), hyphenation (`&shy;`, `hyphens: auto` for pt/es),
  all HTML 4 named entities.

### Fixed — SimpleSign.HtmlToPdf

- `<style>` elements inside the document were ignored and their CSS was rendered as text.
- Tables were not paginated: rows past the bottom of the page were cut off and lost.
- Mixed inline formatting inside table cells (`Total <b>x</b>`) was split onto separate lines.
- Embedded fonts were written once per page instead of once per document.
- Characters outside WinAnsi in standard fonts were measured with the wrong width (overlapping text).
- `body { ... }` rules did not apply to HTML fragments (an implied `<body>` is now created).
- Negative lengths (`margin-left: -10px`, `text-indent: -1em`) were read as percentages.
- A forced page break after the last element added a blank page.
- Named entities other than `&amp; &lt; &gt; &quot; &apos; &nbsp;` were left undecoded.

### Changed — SimpleSign.HtmlToPdf (behavior)

- Words of the same style on a line are emitted as one text run (smaller PDFs, better text
  extraction/copy-paste).
- Auto-width tables shrink to their content like browsers; use `width: 100%` for full width.
- Unknown elements are inline (browser behavior); `<td>`/`<th>` default to `vertical-align: middle`;
  `<a>` without `href` is no longer styled as a link.
- Colors with alpha are drawn with PDF transparency (`PdfColor.Alpha`) instead of being ignored.
- Hostile input is bounded: conditional at-rules nest at most 16 levels, `:not()` 8,
  `calc()` 32, SVG documents 128, and an SVG embedding itself through `<image>` stops after 4 levels.
- `CssParser.ParseLength` encodes percentages as values ≤ −100000 (−100000 − p) so negative
  lengths stay representable.
- Text with embedded fonts is shaped (kerning/ligatures change widths slightly); hard hyphens are
  line-break opportunities; elements with `overflow: hidden` and a fixed height keep that height.
- Every PDF now contains at least one page (empty documents produce a blank page).

### Added — Signature Appearance

- Customizable stamp text: `SignedByLabel` (replaces "Signed by"; an empty string hides the
  line), `ReasonLabel`, `LocationLabel`, `DateLabel` and `SignerDisplayName`, plus the
  `WithLabels(...)` clone method.
- Date display options: `DateFormat`, `TimeZone` and `DateCulture`, plus `WithDateFormat(...)`.
  With a time zone other than UTC the default format shows the offset (`11:30 UTC-03:00`).
- `BackgroundColor`, fixed `Width`/`Height`, `MaxTextLength`, and `BackgroundImageFit`
  (`Stretch`, `Contain`, `Cover`).
- PNG backgrounds with transparency (RGBA, gray+alpha and palette images with `tRNS`) are embedded
  with a soft mask, so a scanned handwritten signature can sit over the stamp. Palette PNGs
  (1/2/4/8-bit) are now accepted.
- `TextAlignment` (`Left`, `Center`, `Right`), `VerticalAlignment` (`Top`, `Middle`, `Bottom`) and
  `ShrinkToFit` (default on): with a fixed `Width`/`Height`, text that does not fit is scaled down
  instead of being clipped.
- CLI: `--signed-by-label`, `--reason-label`, `--location-label`, `--date-label`, `--date-format`,
  `--time-zone`, `--background-color`, `--image-fit`, `--stamp-width`, `--stamp-height` and
  `--text-align`.
- HostSigner: `POST /api/sign-file` accepts an optional `stamp` object (labels, date format, time
  zone, position, size, alignment), and the Sign page has fields for them. The visible stamp now
  shows the reason and location when they are given, and is placed automatically when no
  position is set.

### Fixed — Signature Appearance

- The stamp size now uses the font's real character widths and the configured font sizes. Large
  font sizes no longer overflow the stamp, and line spacing grows with the font size. Stamps with the
  default fonts are narrower than before, because the old estimate was too wide.
- The border is drawn over the background image instead of under it.
- Grayscale and CMYK JPEG backgrounds use the right color space. JPEG dimensions are read by
  walking the marker segments, so bytes inside metadata are no longer taken for the frame header.
- Characters the stamp font cannot show are replaced with readable text (for example `–` → `-`,
  `Ł` → `L`), instead of all becoming `?`.
- Reason, location and extra lines always use the label font size; before, they used the name size
  when the date was hidden.
- The PDF/A-1 check only reports PNG backgrounds that actually have transparency.
- Helvetica-Bold, Times-Roman and Times-Bold stamps are measured with their own character widths
  instead of an approximation, so the stamp fits the text.

### Fixed — Signature Dictionary

- `/Name`, `/Reason`, `/Location`, `/ContactInfo` and the field name (`/T`) are written as UTF-16
  when they contain characters outside PDFDocEncoding (for example `Ł`, `€`, Greek or Cyrillic).
  Before, those characters became `?` in the signature panel of PDF readers.

## Older releases

Versions 0.2.0 to 0.9.3 are recorded in the
[changelog at tag `pre-cleanup`](https://github.com/eupassarin/SimpleSign/blob/pre-cleanup/CHANGELOG.md).
