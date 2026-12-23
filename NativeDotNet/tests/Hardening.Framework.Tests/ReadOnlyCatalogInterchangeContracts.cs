// <copyright file="ReadOnlyCatalogInterchangeContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Independent strict-schema and negative-authority evidence exchange checks.</summary>
public sealed class ReadOnlyCatalogInterchangeContracts
{
    /// <summary>Canonical inert previews round-trip without admitting any Windows policy.</summary>
    [Fact]
    public void ExactOriginalCatalogEvidenceRoundTripsWithoutPolicyAuthority()
    {
        var original = Catalog.LoadEmbedded();
        byte[] payload = ReadOnlyCatalogInterchange.Export(original);
        var report = ReadOnlyCatalogInterchange.Inspect(payload, original);
        Assert.InRange(payload.Length, 1, ReadOnlyCatalogInterchange.MaximumBytes);
        Assert.Equal(payload, ReadOnlyCatalogInterchange.Export(original));
        Assert.Equal(3, report.Count);
        Assert.Contains("exact original catalog SHA-256 verified", report[0], StringComparison.Ordinal);
        Assert.Contains("Control references=342; admitted=0", report[1], StringComparison.Ordinal);
        Assert.Contains("No imported selections", report[2], StringComparison.Ordinal);
    }

    /// <summary>Unknown schema fields and duplicate fields cannot bypass the admission gate.</summary>
    /// <param name="variant">The injected offline JSON mutation.</param>
    [Theory]
    [InlineData("unknown")]
    [InlineData("duplicate")]
    [InlineData("forged-hash")]
    [InlineData("selected")]
    [InlineData("release")]
    [InlineData("count")]
    [InlineData("schema")]
    [InlineData("kind")]
    public void ForgedOrExtendedDocumentIsRejected(string variant)
    {
        string valid = Encoding.UTF8.GetString(ReadOnlyCatalogInterchange.Export(Catalog.LoadEmbedded()));
        string altered = variant switch
        {
            "unknown" => valid.Replace("\"schema\":1", "\"untrusted\":true,\"schema\":1", StringComparison.Ordinal),
            "duplicate" => valid.Replace("\"schema\":1", "\"schema\":1,\"schema\":1", StringComparison.Ordinal),
            "forged-hash" => valid.Replace(Catalog.ExpectedHash, new string('0', 64), StringComparison.Ordinal),
            "selected" => valid.Replace("\"selectedIds\":[]", "\"selectedIds\":[\"R001\"]", StringComparison.Ordinal),
            "release" => valid.Replace("\"releaseAuthorized\":false", "\"releaseAuthorized\":true", StringComparison.Ordinal),
            "count" => valid.Replace("\"catalogCount\":342", "\"catalogCount\":1", StringComparison.Ordinal),
            "schema" => valid.Replace("\"schema\":1", "\"schema\":2", StringComparison.Ordinal),
            "kind" => valid.Replace("NativeCatalogEvidencePreview", "ImportedPolicyApplyPackage", StringComparison.Ordinal),
            _ => throw new InvalidOperationException("Unknown mutation fixture."),
        };

        Assert.NotEqual(valid, altered, StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCatalogInterchange.Inspect(Encoding.UTF8.GetBytes(altered), Catalog.LoadEmbedded()));
    }

    /// <summary>Truncated, malformed and oversized external documents fail before policy inspection.</summary>
    [Fact]
    public void InvalidSizesAndMalformedJsonAreDenied()
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() => ReadOnlyCatalogInterchange.Inspect(Array.Empty<byte>(), catalog));
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCatalogInterchange.Inspect(new byte[ReadOnlyCatalogInterchange.MaximumBytes + 1], catalog));
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCatalogInterchange.Inspect("{"u8.ToArray(), catalog));
    }

    /// <summary>Altered original-catalog inputs can neither export nor import valid evidence.</summary>
    [Fact]
    public void UntrustedCatalogFailsBeforeEvidenceIsIssued()
    {
        var original = Catalog.LoadEmbedded();
        var reordered = original.Reverse().ToArray();
        byte[] evidence = ReadOnlyCatalogInterchange.Export(original);
        Assert.Throws<InvalidDataException>(() => ReadOnlyCatalogInterchange.Export(reordered));
        Assert.Throws<InvalidDataException>(() => ReadOnlyCatalogInterchange.Inspect(evidence, reordered));
    }
}
