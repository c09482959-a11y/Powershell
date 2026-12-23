// <copyright file="CatalogAdversarialAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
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

    /// <summary>A null catalog element must produce a stable rejection, not an unhandled null dereference.</summary>
    [Fact]
    public void NullOriginalCatalogRowIsRejected()
    {
        var rows = JsonNode.Parse(JsonSerializer.Serialize(Catalog.LoadEmbedded()))!.AsArray();
        rows[0] = null;
        Assert.Throws<InvalidDataException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(rows.ToJsonString())));
    }

    /// <summary>A four-character identifier cannot impersonate an original ASCII catalog identity.</summary>
    /// <param name="id">A malformed original control identifier.</param>
    [Theory]
    [InlineData("r001")]
    [InlineData("R-01")]
    [InlineData("Z001")]
    [InlineData("R 01")]
    public void WrongOriginalCatalogIdGrammarIsRejected(string id)
    {
        var rows = JsonNode.Parse(JsonSerializer.Serialize(Catalog.LoadEmbedded()))!.AsArray();
        rows[0]!["Id"] = id;
        Assert.Throws<InvalidDataException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(rows.ToJsonString())));
    }

    /// <summary>Mandatory identity and display fields cannot be blank.</summary>
    /// <param name="field">The required field to challenge.</param>
    [Theory]
    [InlineData("Category")]
    [InlineData("Topic")]
    [InlineData("Key")]
    [InlineData("Name")]
    [InlineData("Page")]
    public void MissingRequiredOriginalCatalogFieldIsRejected(string field)
    {
        var rows = JsonNode.Parse(JsonSerializer.Serialize(Catalog.LoadEmbedded()))!.AsArray();
        rows[0]![field] = string.Empty;
        Assert.Throws<InvalidDataException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(rows.ToJsonString())));
    }

    /// <summary>A null character in a target registry key is never an admissible original catalog target.</summary>
    [Fact]
    public void ControlCharacterInOriginalCatalogIdentityIsRejected()
    {
        var rows = JsonNode.Parse(JsonSerializer.Serialize(Catalog.LoadEmbedded()))!.AsArray();
        rows[0]!["Key"] = string.Concat("Software", (char)0, "Policies");
        Assert.Throws<InvalidDataException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(rows.ToJsonString())));
    }
}
