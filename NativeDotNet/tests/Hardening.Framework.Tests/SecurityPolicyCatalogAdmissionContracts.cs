// <copyright file="SecurityPolicyCatalogAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Windows;
using Xunit;

/// <summary>Guards read-only security policy observation against unadmitted catalog changes.</summary>
public sealed class SecurityPolicyCatalogAdmissionContracts
{
    private static readonly CatalogEntry Original = Catalog.LoadEmbedded().Single(
        row => string.Equals(row.Id, "S003", StringComparison.Ordinal));

    /// <summary>A forged control must not become an admitted native security observation.</summary>
    /// <param name="variation">The modified original catalog field.</param>
    [Theory]
    [InlineData("Id")]
    [InlineData("Key")]
    [InlineData("Name")]
    [InlineData("Value")]
    [InlineData("Tier")]
    [InlineData("Category")]
    [InlineData("Topic")]
    [InlineData("Label")]
    public void ForgedSecurityCatalogRowIsRejected(string variation)
    {
        var forged = variation switch
        {
            "Id" => Original with { Id = "X999" },
            "Key" => Original with { Key = "Unsupported Section" },
            "Name" => Original with { Name = "FORGED" },
            "Value" => Original with { Value = "FORGED" },
            "Tier" => Original with { Tier = "Custom" },
            "Category" => Original with { Category = "FORGED" },
            "Topic" => Original with { Topic = "FORGED" },
            "Label" => Original with { Label = "FORGED" },
            _ => throw new InvalidOperationException("Unexpected test variation."),
        };

        var observation = SecurityPolicyReader.Observe(forged);
        Assert.False(observation.Known);
        Assert.Equal("Unknown - unadmitted security control", observation.Display);
    }

    /// <summary>The original unsupported native setting remains explicitly unknown, without an OS query.</summary>
    [Fact]
    public void AuthenticUnsupportedSecurityRowPassesCatalogAdmission()
    {
        Assert.Equal("Security", Original.Kind);
        Assert.Equal("Computer", Original.Scope);
        Assert.Equal("System Access", Original.Key);
        Assert.Equal("PasswordComplexity", Original.Name);
        var observation = SecurityPolicyReader.Observe(Original);
        Assert.False(observation.Known);
        Assert.Equal("Unknown - native security acquisition not implemented", observation.Display);
    }
}
