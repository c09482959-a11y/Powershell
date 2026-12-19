// <copyright file="RuleHelpExplicitNullContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

/// <summary>Verifies explicit JSON null cannot bypass the required offline-help article contract.</summary>
public sealed class RuleHelpExplicitNullContracts
{
    /// <summary>An article carrying any null required field must fail during strict JSON decoding.</summary>
    /// <param name="requiredProperty">The required nonnullable article member to corrupt.</param>
    [Theory]
    [InlineData("Id")]
    [InlineData("Description")]
    [InlineData("Article")]
    [InlineData("Source")]
    [InlineData("ReviewStatus")]
    [InlineData("ContentSha256")]
    public void RequiredArticleStringCannotBeExplicitlyNull(string requiredProperty)
    {
        using var resource = typeof(RuleHelp).Assembly.GetManifestResourceStream("Hardening.RuleHelp.json")
            ?? throw new InvalidDataException("Canonical help resource absent.");
        var doc = JsonNode.Parse(resource)!.AsObject();
        doc["Articles"]![0]![requiredProperty] = null;
        var bytes = Encoding.UTF8.GetBytes(doc.ToJsonString());
        var canonicalGuide = RuleHelp.LoadEmbedded().Guide;
        var admittedCatalog = Catalog.LoadEmbedded();
        Assert.Throws<JsonException>(() => RuleHelp.Parse(bytes, canonicalGuide, admittedCatalog));
    }
}
