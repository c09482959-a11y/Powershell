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
}
