// <copyright file="HelpIntegrityContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json.Nodes;
using Xunit;

/// <summary>Checks rejection of inconsistent offline help documents and complete catalog lookup.</summary>
public sealed class HelpIntegrityContracts
{
    /// <summary>Checks rejection when the catalog digest is replaced.</summary>
    [Fact]
    public void WrongCatalogDigestRejected()
    {
        var document = Document();
        document["CatalogSha256"] = new string('0', 64);
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Checks rejection when article text changes without a matching digest.</summary>
    [Fact]
    public void ChangedArticleWithOldDigestRejected()
    {
        var document = Document();
        document["Articles"]![0]!["Article"] = "Changed content cannot retain the admitted digest.";
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Checks rejection of an additional duplicate article.</summary>
    [Fact]
    public void DuplicateRuleRejected()
    {
        var document = Document();
        var articles = document["Articles"]!.AsArray();
        articles.Add(articles[0]!.DeepClone());
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Checks rejection of an article assigned to an unknown identifier.</summary>
    [Fact]
    public void ForeignRuleRejected()
    {
        var document = Document();
        document["Articles"]![0]!["Id"] = "Z999";
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Checks rejection when an article identifier is reassigned.</summary>
    [Fact]
    public void ReassignedArticleCannotRetainDigest()
    {
        var document = Document();
        document["Articles"]![0]!["Id"] = "R236";
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Checks rejection when review status changes without a matching digest.</summary>
    [Fact]
    public void ChangedReviewDispositionCannotRetainDigest()
    {
        var document = Document();
        document["Articles"]![0]!["ReviewStatus"] = "Approved";
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Checks rejection of an incomplete article population.</summary>
    [Fact]
    public void MissingArticleRejected()
    {
        var document = Document();
        document["Articles"]!.AsArray().RemoveAt(0);
        Assert.Throws<InvalidDataException>(() => Parse(document));
    }

    /// <summary>Checks exact lookup coverage for every catalog entry, including custom-only controls.</summary>
    [Fact]
    public void EveryCatalogRuleResolves()
    {
        var help = RuleHelp.LoadEmbedded();
        var catalog = Catalog.LoadEmbedded();
        Assert.Equal(342, catalog.Count);
        Assert.Equal(342, catalog.Count(row => string.Equals(help.Find(row.Id)?.Id, row.Id, StringComparison.Ordinal)));
        Assert.Equal(0, catalog.Count(row => help.Find(row.Id) is null));
        Assert.All(catalog.Where(r => r.CustomOnly), row => Assert.NotNull(help.Find(row.Id)));

        // Validate the actual positional JSON constructor contract without
        // modifying or independently admitting any security rule.
        var admitted = help.Find(catalog[0].Id) ?? throw new InvalidDataException("Missing first admitted help article.");
        var typedArticle = new RuleArticle(
            admitted.Id,
            admitted.Description,
            admitted.Article,
            admitted.Source,
            admitted.ReviewStatus,
            admitted.ContentSha256);
        var rehydrated = System.Text.Json.JsonSerializer.Deserialize<RuleArticle>(
            System.Text.Json.JsonSerializer.Serialize(typedArticle));
        Assert.NotNull(rehydrated);
        Assert.Equal(typedArticle, rehydrated);
    }

    private static JsonObject Document()
    {
        using var stream = typeof(RuleHelp).Assembly.GetManifestResourceStream("Hardening.RuleHelp.json") ?? throw new InvalidDataException("Missing help.");
        return JsonNode.Parse(stream)!.AsObject();
    }

    private static RuleHelp Parse(JsonObject document) => RuleHelp.Parse(Encoding.UTF8.GetBytes(document.ToJsonString()), RuleHelp.LoadEmbedded().Guide, Catalog.LoadEmbedded());
}