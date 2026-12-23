// <copyright file="RuleHelpParserAdversarialContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Xunit;

/// <summary>Checks malicious help metadata cannot bypass source, identity, uniqueness or digest validation.</summary>
public sealed class RuleHelpParserAdversarialContracts
{
    /// <summary>Invalid root schema or extra fields cannot be treated as a reviewed offline help package.</summary>
    [Fact]
    public void ExtraRootPropertyIsRejectedBeforeArticlePublication()
    {
        var document = Document();
        document["Unexpected"] = true;
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Only the exact help schema version may be parsed.</summary>
    [Fact]
    public void InvalidSchemaVersionIsRejected()
    {
        var document = Document();
        document["Schema"] = 3;
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Non-object help roots cannot masquerade as a valid catalog package.</summary>
    [Fact]
    public void ArrayRootIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse("[]"u8.ToArray(), Guide(), Catalog.LoadEmbedded()));
    }

    /// <summary>The help parser must reject extra article fields even with otherwise valid content.</summary>
    [Fact]
    public void ExtraArticlePropertyIsRejected()
    {
        var document = Document();
        document["Articles"]![0]!["Unexpected"] = "malicious";
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>The article collection must retain the exact canonical 342 article population.</summary>
    [Fact]
    public void EmptyArticleCollectionIsRejected()
    {
        var document = Document();
        document["Articles"] = new JsonArray();
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>A string cannot substitute for an array of independent article objects.</summary>
    [Fact]
    public void StringArticlePopulationIsRejected()
    {
        var document = Document();
        document["Articles"] = "invalid";
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Each article must retain object shape instead of raw text or scalar data.</summary>
    [Fact]
    public void ArticleScalarIsRejected()
    {
        var document = Document();
        document["Articles"]![0] = "invalid";
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Recomputing an article digest cannot legitimize an unknown or case-aliased catalog identity.</summary>
    [Fact]
    public void UnknownIdentityIsRejectedEvenWithRecalculatedDigest()
    {
        var document = Document();
        var article = document["Articles"]![0]!;
        article["Id"] = "a001";
        Sign(article);
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Two valid catalog identities cannot alias the same article ID even with valid individual digests.</summary>
    [Fact]
    public void DuplicateValidArticleIdentityIsRejectedEvenWithRecalculatedDigest()
    {
        var document = Document();
        var articles = document["Articles"]!.AsArray();
        var first = articles[0]!;
        first["Id"] = articles[1]!["Id"]!.GetValue<string>();
        Sign(first);
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Identical descriptions are not accepted as individually authored semantic help.</summary>
    [Fact]
    public void ReusedDescriptionIsRejectedEvenWithRecalculatedDigest()
    {
        var document = Document();
        var articles = document["Articles"]!.AsArray();
        var second = articles[1]!;
        second["Description"] = articles[0]!["Description"]!.GetValue<string>();
        Sign(second);
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>The longer explanation requirement cannot be bypassed by recomputing its checksum.</summary>
    [Fact]
    public void DescriptionOnlyArticleIsRejectedEvenWithRecalculatedDigest()
    {
        var document = Document();
        var article = document["Articles"]![0]!;
        article["Article"] = article["Description"]!.GetValue<string>();
        Sign(article);
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Review status cannot be removed even when the article content hash is recalculated.</summary>
    [Fact]
    public void BlankReviewDispositionIsRejectedEvenWithRecalculatedDigest()
    {
        var document = Document();
        var article = document["Articles"]![0]!;
        article["ReviewStatus"] = " ";
        Sign(article);
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Non-HTTPS source links cannot be legitimized by recalculating a source-bound digest.</summary>
    /// <param name="badSource">The unsupported non-HTTPS source value.</param>
    [Theory]
    [InlineData("http://example.org/document")]
    [InlineData("ftp://example.org/document")]
    [InlineData("file:///C:/untrusted/document")]
    public void NonHttpsSourceIsRejectedEvenWithRecalculatedDigest(string badSource)
    {
        var document = Document();
        var article = document["Articles"]![0]!;
        article["Source"] = badSource;
        Sign(article);
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>A blank local guide cannot make an otherwise well-signed help package acceptable.</summary>
    [Fact]
    public void WhitespaceGuideIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(Encoding.UTF8.GetBytes(Document().ToJsonString()), " ", Catalog.LoadEmbedded()));
    }

    /// <summary>A maximal-size guard must fire before untrusted oversized bytes can be parsed.</summary>
    [Fact]
    public void OversizedHelpDocumentIsRejected()
    {
        var oversized = new byte[4_000_001];
        Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(oversized, Guide(), Catalog.LoadEmbedded()));
    }

    /// <summary>Lookups require the exact case-sensitive canonical policy identity.</summary>
    [Fact]
    public void LookupNeverAliasesCasedOrMissingPolicyIdentifiers()
    {
        var help = RuleHelp.LoadEmbedded();
        Assert.NotNull(help.Find("A001"));
        Assert.Null(help.Find("a001"));
        Assert.Null(help.Find("Z999"));
        Assert.Null(help.Find(null));
    }

    /// <summary>The size limit accepts exactly four million valid UTF-8 JSON bytes.</summary>
    [Fact]
    public void ExactMaximumHelpDocumentSizeRetainsValidCanonicalArticles()
    {
        var canonical = Encoding.UTF8.GetBytes(Document().ToJsonString());
        Assert.True(canonical.Length < 4_000_000);
        var padded = new byte[4_000_000];
        Array.Fill(padded, (byte)' ');
        canonical.CopyTo(padded, 0);
        Assert.Equal(342, RuleHelp.Parse(padded, Guide(), Catalog.LoadEmbedded()).Count);
    }

    /// <summary>The caller must supply independent guide and catalog inputs.</summary>
    [Fact]
    public void NullGuideAndCatalogInputsFailNamedPublicPreconditions()
    {
        var valid = Encoding.UTF8.GetBytes(Document().ToJsonString());
        var nullGuide = Assert.Throws<ArgumentNullException>(() => RuleHelp.Parse(valid, null!, Catalog.LoadEmbedded()));
        var nullCatalog = Assert.Throws<ArgumentNullException>(() => RuleHelp.Parse(valid, Guide(), null!));
        Assert.Equal("guide", nullGuide.ParamName);
        Assert.Equal("catalog", nullCatalog.ParamName);
    }

    /// <summary>Bad guide content and excess byte count have the same exact size/guide rejection reason.</summary>
    [Fact]
    public void InvalidGuideAndOversizedDocumentReportTheSizeGuard()
    {
        var document = Encoding.UTF8.GetBytes(Document().ToJsonString());
        var empty = Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(document, "   ", Catalog.LoadEmbedded()));
        Assert.Equal("Invalid help size.", empty.Message);
        var oversized = Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(new byte[4_000_001], Guide(), Catalog.LoadEmbedded()));
        Assert.Equal("Invalid help size.", oversized.Message);
    }

    /// <summary>A malformed root is rejected as a document, not as an otherwise trustworthy catalog.</summary>
    [Fact]
    public void ArrayRootHasExactDocumentFailure()
    {
        var failure = Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse("[]"u8.ToArray(), Guide(), Catalog.LoadEmbedded()));
        Assert.Equal("Invalid help document.", failure.Message);
    }

    /// <summary>Unexpected root metadata is separately rejected at the catalog binding check.</summary>
    [Fact]
    public void UnexpectedRootMetadataHasExactCatalogFailure()
    {
        var document = Document();
        document["Unexpected"] = 1;
        var failure = Assert.Throws<InvalidDataException>(() => Parse(document));
        Assert.Equal("Help catalog mismatch.", failure.Message);
    }

    /// <summary>Extra article fields must be rejected before any article content is trusted.</summary>
    [Fact]
    public void UnexpectedArticlePropertyHasExactShapeFailure()
    {
        var document = Document();
        document["Articles"]![0]!["Unexpected"] = 1;
        var failure = Assert.Throws<InvalidDataException>(() => Parse(document));
        Assert.Equal("Invalid article shape.", failure.Message);
    }

    /// <summary>Malformed source URI is not accepted even if a malicious author recomputes its digest.</summary>
    [Fact]
    public void MaliciousSourceWithValidRecomputedDigestHasExactArticleFailure()
    {
        var document = Document();
        var article = document["Articles"]![0]!;
        article["Source"] = "file:///C:/untrusted";
        Sign(article);
        var failure = Assert.Throws<InvalidDataException>(() => Parse(document));
        Assert.Equal("Invalid help article.", failure.Message);
    }

    /// <summary>Changing otherwise valid article text without re-signing must fail checksum verification.</summary>
    [Fact]
    public void AlteredArticleTextHasExactDigestFailure()
    {
        var document = Document();
        var originalArticle = document["Articles"]![0]!["Article"]!.GetValue<string>();
        document["Articles"]![0]!["Article"] = originalArticle + " Additional unsanctioned text invalidates its original digest.";
        var failure = Assert.Throws<InvalidDataException>(() => Parse(document));
        Assert.Equal("Help article digest mismatch.", failure.Message);
    }

    /// <summary>Duplicate root keys must be found before any other missing-metadata rejection.</summary>
    [Fact]
    public void DuplicateRootPropertyIsDetectedBeforeRequiredMetadataValidation()
    {
        var document = Document();
        Assert.True(document.Remove("CatalogSha256"));
        var json = document.ToJsonString();
        const string field = "\"Schema\":2";
        Assert.Contains(field, json, StringComparison.Ordinal);
        var duplicated = json.Replace(field, field + "," + field, StringComparison.Ordinal);
        var failure = Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(Encoding.UTF8.GetBytes(duplicated), Guide(), Catalog.LoadEmbedded()));
        Assert.Equal("Duplicate help property.", failure.Message);
    }

    /// <summary>Duplicate article names must fail even when the field count is otherwise unchanged.</summary>
    [Fact]
    public void DuplicateArticleIdIsDetectedBeforeMissingChecksumFieldValidation()
    {
        var document = Document();
        var article = document["Articles"]![0]!.AsObject();
        var id = article["Id"]!.GetValue<string>();
        Assert.True(article.Remove("ContentSha256"));
        var json = document.ToJsonString();
        var field = "\"Id\":\"" + id + "\"";
        Assert.Contains(field, json, StringComparison.Ordinal);
        var duplicated = json.Replace(field, field + "," + field, StringComparison.Ordinal);
        var failure = Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(Encoding.UTF8.GetBytes(duplicated), Guide(), Catalog.LoadEmbedded()));
        Assert.Equal("Duplicate help property.", failure.Message);
    }

    /// <summary>Reusing canonical IDs cannot conceal changes to the original control semantics.</summary>
    [Fact]
    public void CallerModifiedCatalogRecordCannotBindOriginalHelp()
    {
        var altered = Catalog.LoadEmbedded().ToArray();
        altered[0] = altered[0] with { Label = altered[0].Label + " [untrusted]" };
        Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(Encoding.UTF8.GetBytes(Document().ToJsonString()), Guide(), altered));
    }

    /// <summary>The help boundary cannot accept extra rows hidden by a dishonest collection Count.</summary>
    [Fact]
    public void DishonestCatalogEnumerationCannotPublishOriginalHelp()
    {
        var dishonest = new ExtraEnumeratedCatalog(Catalog.LoadEmbedded());
        var rejected = Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(Encoding.UTF8.GetBytes(Document().ToJsonString()), Guide(), dishonest));
        Assert.Equal("Help catalog mismatch.", rejected.Message);
        Assert.Null(rejected.InnerException);
    }

    /// <summary>A managed catalog changing Count after enumeration must fail before help can publish.</summary>
    [Fact]
    public void CatalogWhoseCountChangesAfterEnumerationIsRejected()
    {
        var shifting = new CountChangesAfterEnumeration(Catalog.LoadEmbedded());
        var rejected = Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(Encoding.UTF8.GetBytes(Document().ToJsonString()), Guide(), shifting));
        Assert.Equal("Help catalog mismatch.", rejected.Message);
    }

    /// <summary>An inconsistent catalog enumerator becomes a bounded data rejection with preserved cause.</summary>
    [Fact]
    public void ThrowingCatalogEnumeratorIsNormalizedToInvalidData()
    {
        var inconsistent = new ThrowingCatalogEnumerator(Catalog.LoadEmbedded());
        var rejected = Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(Encoding.UTF8.GetBytes(Document().ToJsonString()), Guide(), inconsistent));
        Assert.Equal("Help catalog mismatch.", rejected.Message);
        Assert.IsType<InvalidOperationException>(rejected.InnerException);
    }

    /// <summary>Nullable article fields cannot bypass strongly typed JSON constructor requirements.</summary>
    /// <param name="field">The nonnullable article member to replace with JSON null.</param>
    [Theory]
    [InlineData("Id")]
    [InlineData("Description")]
    [InlineData("Article")]
    [InlineData("Source")]
    [InlineData("ReviewStatus")]
    [InlineData("ContentSha256")]
    public void NullRequiredArticleMemberIsRejectedByTypedDeserializer(string field)
    {
        var document = Document();
        document["Articles"]![0]![field] = null;
        Assert.Throws<System.Text.Json.JsonException>(() => Parse(document));
    }

    /// <summary>A catalog with a falsely low declared count cannot be treated as the 342 admitted controls.</summary>
    [Fact]
    public void UnderreportedCatalogCountCannotBindHelp()
    {
        var misreported = new UnderreportedCatalogCount(Catalog.LoadEmbedded());
        var rejected = Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(Encoding.UTF8.GetBytes(Document().ToJsonString()), Guide(), misreported));
        Assert.Equal("Help catalog mismatch.", rejected.Message);
        Assert.Null(rejected.InnerException);
    }

    /// <summary>A catalog may not hide its initial undercount by correcting Count after it is enumerated.</summary>
    [Fact]
    public void InitialUnderreportedCountIsRejectedEvenWhenItLaterCorrects()
    {
        var untrusted = new CountCorrectsAfterEnumeration(Catalog.LoadEmbedded());
        var failure = Assert.Throws<InvalidDataException>(() =>
            RuleHelp.Parse(Encoding.UTF8.GetBytes(Document().ToJsonString()), Guide(), untrusted));
        Assert.Equal("Help catalog mismatch.", failure.Message);
        Assert.Null(failure.InnerException);
    }

    /// <summary>Verify the private resource ingress fails closed for missing and mismatched embedded resources.</summary>
    /// <param name="name">The resource identity being requested.</param>
    /// <param name="digest">The required content digest.</param>
    /// <param name="reason">The expected fail-closed rejection.</param>
    [Theory]
    [InlineData("Hardening.Missing.Help.Resource", "0000000000000000000000000000000000000000000000000000000000000000", "Help resource missing.")]
    [InlineData("Hardening.RuleHelp.json", "0000000000000000000000000000000000000000000000000000000000000000", "Help resource digest mismatch.")]
    [InlineData("Hardening.Guide.txt", "0000000000000000000000000000000000000000000000000000000000000000", "Help resource digest mismatch.")]
    public void EmbeddedHelpResourceMissingOrWrongDigestFailsClosed(string name, string digest, string reason)
    {
        var method = typeof(RuleHelp).GetMethod(
            "ReadResource",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        Assert.NotNull(method);
        var invocation = Assert.Throws<System.Reflection.TargetInvocationException>(
            () => method.Invoke(null, [name, digest]));
        var cause = Assert.IsType<InvalidDataException>(invocation.InnerException);
        Assert.Equal(reason, cause.Message);
    }

    /// <summary>The exact admitted embedded bytes must match both pinned authority digests.</summary>
    /// <param name="name">The approved manifest resource.</param>
    /// <param name="digest">The trusted SHA-256 resource identity.</param>
    [Theory]
    [InlineData("Hardening.RuleHelp.json", "8e7110df5ea89cebcc9de0ce5c23ee83d17b370a93ef5a5dd2689d9131c4a255")]
    [InlineData("Hardening.Guide.txt", "f63977df168a376cc3ddd96001bc16025f6a69d6b73800719048a0b0ed9a0ada")]
    public void EmbeddedResourcesMatchTheirPinnedSha256(string name, string digest)
    {
        var method = typeof(RuleHelp).GetMethod(
            "ReadResource",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        Assert.NotNull(method);
        var value = Assert.IsType<byte[]>(method.Invoke(null, [name, digest]));
        Assert.NotEmpty(value);
        Assert.Equal(digest, Convert.ToHexStringLower(SHA256.HashData(value)));
    }

    /// <summary>Explicit hardened JSON construction requirements must never be silently relaxed.</summary>
    [Fact]
    public void HelpJsonSerializerOptionsRetainRequiredAndNullableContractProtection()
    {
        var field = typeof(RuleHelp).GetField(
            "Options",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
        Assert.NotNull(field);
        var options = Assert.IsType<System.Text.Json.JsonSerializerOptions>(field.GetValue(null));
        Assert.True(options.RespectNullableAnnotations);
        Assert.True(options.RespectRequiredConstructorParameters);
        Assert.Equal(
            System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
            options.UnmappedMemberHandling);
    }

    /// <summary>All 342 exact help records must separate configured values from compatibility guidance.</summary>
    [Fact]
    public void EveryEmbeddedHelpArticleHasSixPlainLanguageSections()
    {
        RuleHelp help = RuleHelp.LoadEmbedded();
        Assert.Equal(342, help.Count);
        foreach (CatalogEntry control in Catalog.LoadEmbedded())
        {
            var article = Assert.IsType<RuleArticle>(help.Find(control.Id));
            Assert.Contains("\nConfigured value\n", article.Article, StringComparison.Ordinal);
            Assert.Contains("\nCompatibility and prerequisites\n", article.Article, StringComparison.Ordinal);
            Assert.DoesNotContain("Configured value and compatibility", article.Article, StringComparison.Ordinal);
        }
    }

    private static JsonObject Document()
    {
        using var stream = typeof(RuleHelp).Assembly.GetManifestResourceStream("Hardening.RuleHelp.json")
            ?? throw new InvalidDataException("Missing canonical help resource.");
        return JsonNode.Parse(stream)!.AsObject();
    }

    private static string Guide() => RuleHelp.LoadEmbedded().Guide;

    private static RuleHelp Parse(JsonObject document) =>
        RuleHelp.Parse(Encoding.UTF8.GetBytes(document.ToJsonString()), Guide(), Catalog.LoadEmbedded());

    /// <summary>Intentionally recomputes a malicious article's digest to test the other semantic guards independently.</summary>
    private static void Sign(JsonNode article)
    {
        string id = article["Id"]!.GetValue<string>();
        string description = article["Description"]!.GetValue<string>();
        string detail = article["Article"]!.GetValue<string>();
        string source = article["Source"]!.GetValue<string>();
        string review = article["ReviewStatus"]!.GetValue<string>();
        string bound = Catalog.ExpectedHash + "\n" + id + "\n" + description + "\n" +
            detail + "\n" + source + "\n" + review;
        article["ContentSha256"] = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(bound)));
    }

    private sealed class ExtraEnumeratedCatalog(IReadOnlyList<CatalogEntry> original) : IReadOnlyList<CatalogEntry>
    {
        public int Count => original.Count;

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            foreach (CatalogEntry item in original)
            {
                yield return item;
            }

            // The published Count omits one trailing record, testing the census boundary.
            yield return original[0];
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    private sealed class CountChangesAfterEnumeration(IReadOnlyList<CatalogEntry> original) : IReadOnlyList<CatalogEntry>
    {
        private bool finished;

        public int Count => this.finished ? original.Count - 1 : original.Count;

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            foreach (CatalogEntry entry in original)
            {
                yield return entry;
            }

            this.finished = true;
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    private sealed class ThrowingCatalogEnumerator(IReadOnlyList<CatalogEntry> original) : IReadOnlyList<CatalogEntry>
    {
        public int Count => original.Count;

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator() => throw new InvalidOperationException("Catalog enumeration failed.");

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    private sealed class UnderreportedCatalogCount(IReadOnlyList<CatalogEntry> original) : IReadOnlyList<CatalogEntry>
    {
        public int Count => original.Count - 1;

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator() => original.GetEnumerator();

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    private sealed class CountCorrectsAfterEnumeration(IReadOnlyList<CatalogEntry> original) : IReadOnlyList<CatalogEntry>
    {
        private bool enumerated;

        public int Count => this.enumerated ? original.Count : original.Count - 1;

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            foreach (CatalogEntry item in original)
            {
                yield return item;
            }

            this.enumerated = true;
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
