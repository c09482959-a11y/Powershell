// <copyright file="CatalogAdversarialAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Hardening.Domain;
using Xunit;

/// <summary>Rejects malformed catalog security records without changing machine policy.</summary>
public sealed class CatalogAdversarialAdmissionContracts
{
    /// <summary>Rejects an invalid audit GUID or disposition independently.</summary>
    /// <param name="property">The only changed audit record field.</param>
    /// <param name="value">The malformed value to inject.</param>
    [Theory]
    [InlineData("Key", "not-a-guid")]
    [InlineData("Value", "4")]
    public void AuditIdentityAndDispositionMustEachPassIndependentValidation(string property, string value)
    {
        var array = JsonNode.Parse(JsonSerializer.Serialize(Catalog.LoadEmbedded()))!.AsArray();
        var audit = array.Single(row =>
            string.Equals(row?["Id"]?.GetValue<string>(), "A001", StringComparison.Ordinal))!.AsObject();
        audit[property] = value;

        var failure = Assert.Throws<InvalidDataException>(
            () => Catalog.Parse(Encoding.UTF8.GetBytes(array.ToJsonString())));
        Assert.Equal("Invalid audit record.", failure.Message);
    }

    /// <summary>Rejects a syntactically invalid DWORD rather than silently admitting the registry record.</summary>
    [Fact]
    public void RegistryDwordMustParseBeforeCatalogAdmission()
    {
        var array = JsonNode.Parse(JsonSerializer.Serialize(Catalog.LoadEmbedded()))!.AsArray();
        var registry = array.Single(row =>
            string.Equals(row?["Id"]?.GetValue<string>(), "R001", StringComparison.Ordinal))!.AsObject();
        registry["Value"] = "DWORD:invalid";

        Assert.Throws<FormatException>(
            () => Catalog.Parse(Encoding.UTF8.GetBytes(array.ToJsonString())));
    }

    /// <summary>Rejects a DWORD that exceeds the native 32-bit integer boundary.</summary>
    [Fact]
    public void RegistryDwordOverflowCannotEnterAnAdmittedCatalog()
    {
        var array = JsonNode.Parse(JsonSerializer.Serialize(Catalog.LoadEmbedded()))!.AsArray();
        var registry = array.Single(row =>
            string.Equals(row?["Id"]?.GetValue<string>(), "R001", StringComparison.Ordinal))!.AsObject();
        registry["Value"] = "DWORD:4294967296";

        Assert.Throws<OverflowException>(
            () => Catalog.Parse(Encoding.UTF8.GetBytes(array.ToJsonString())));
    }
}
