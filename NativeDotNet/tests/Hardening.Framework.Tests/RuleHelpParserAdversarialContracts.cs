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
