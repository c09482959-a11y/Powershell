// <copyright file="RegistryAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Windows;
using Xunit;

/// <summary>Guards read-only registry observations against forged catalog records.</summary>
public sealed class RegistryAdmissionContracts
{
    private static readonly CatalogEntry Authentic = Catalog.LoadEmbedded().First(
        row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal));

    /// <summary>Rejects a fabricated registry lookup before trusting absence as evidence.</summary>
    /// <param name="variation">The modified catalog field.</param>
    [Theory]
    [InlineData("Id")]
    [InlineData("Key")]
    [InlineData("Name")]
    [InlineData("Value")]
    [InlineData("Tier")]
    [InlineData("Category")]
    public void DirectRegistryReaderRejectsModifiedOriginalRecord(string variation)
    {
        var row = Modified(variation);
        var result = RegistryReader.Observe(row);
        Assert.False(result.Known);
        Assert.Equal("Unknown - unadmitted registry control", result.Display);
    }

    /// <summary>Rejects all modified original records in the local Registry.pol reader.</summary>
    /// <param name="variation">The modified catalog field.</param>
    [Theory]
    [InlineData("Id")]
    [InlineData("Key")]
    [InlineData("Name")]
    [InlineData("Value")]
    [InlineData("Tier")]
    [InlineData("Category")]
    public void LocalRegistryPolicyReaderRejectsModifiedOriginalRecord(string variation)
    {
        var result = new LocalPolicyReader().Observe(Modified(variation));
        Assert.False(result.Known);
        Assert.Equal("Unknown - unadmitted registry control", result.Display);
    }

    /// <summary>Authentic registry control does not fail catalog admission.</summary>
    [Fact]
    public void AuthenticRegistryControlCanEnterDirectReader()
    {
        var result = RegistryReader.Observe(Authentic);
        Assert.NotEqual("Unknown - unadmitted registry control", result.Display, StringComparer.Ordinal);
    }

    /// <summary>Authentic local registry control does not fail catalog admission.</summary>
    [Fact]
    public void AuthenticRegistryControlCanEnterLocalPolicyReader()
    {
        var result = new LocalPolicyReader().Observe(Authentic);
        Assert.NotEqual("Unknown - unadmitted registry control", result.Display, StringComparer.Ordinal);
    }

    private static CatalogEntry Modified(string variation) => variation switch
    {
        "Id" => Authentic with { Id = "X999" },
        "Key" => Authentic with { Key = @"SOFTWARE\Unadmitted\Forgeries" },
        "Name" => Authentic with { Name = "ForgedValue" },
        "Value" => Authentic with { Value = "FORGED" },
        "Tier" => Authentic with { Tier = "Custom" },
        "Category" => Authentic with { Category = "FORGED" },
        _ => throw new InvalidOperationException("Unsupported test variation."),
    };
}
