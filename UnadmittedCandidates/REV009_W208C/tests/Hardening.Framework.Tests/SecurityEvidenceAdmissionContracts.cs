// <copyright file="SecurityEvidenceAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Hardening.Domain;
using Hardening.Windows;
using Xunit;

/// <summary>Adversarial read-only admission checks for exported policy and security principals.</summary>
public sealed class SecurityEvidenceAdmissionContracts
{
    private static readonly IReadOnlyList<CatalogEntry> Admitted = Catalog.LoadEmbedded();
    private static readonly string[] ValidSecuritySid = ["S-1-5-18"];

    /// <summary>Authentic records alone can be recognized as supported export identities.</summary>
    [Fact]
    public void ExactOriginalExportIdentityIsSupported()
    {
        Assert.True(SecurityExportReader.Supports(PasswordComplexity()));
    }

    /// <summary>Caller changes to a genuine security control must not be treated as admitted.</summary>
    /// <param name="field">The specific forged record field.</param>
    [Theory]
    [InlineData("Id")]
    [InlineData("Scope")]
    [InlineData("Value")]
    [InlineData("Tier")]
    public void AlteredSecurityControlCannotBeSupported(string field)
    {
        var row = PasswordComplexity();
        var forged = field switch
        {
            "Id" => row with { Id = "X999" },
            "Scope" => row with { Scope = "User" },
            "Value" => row with { Value = "FORGED" },
            "Tier" => row with { Tier = "Custom" },
            _ => throw new InvalidOperationException("Unsupported test variation."),
        };
        Assert.False(SecurityExportReader.Supports(forged));
    }

    /// <summary>Exact catalog export inspection preserves a known security observation.</summary>
    [Fact]
    public void CompleteAdmittedExportCatalogRemainsReadable()
    {
        var result = SecurityExportReader.Parse(ExportFixture(), Admitted);
        Assert.True(result[PasswordComplexity().Id].Known);
        Assert.Equal("1", result[PasswordComplexity().Id].Display);
    }

    /// <summary>Modified or omitted original catalog records cannot create accepted observations.</summary>
    /// <param name="variation">The invalid external catalog variation.</param>
    [Theory]
    [InlineData("forged")]
    [InlineData("missing")]
    [InlineData("reordered")]
    [InlineData("duplicated")]
    public void ExportParsingRejectsNonAdmittedCatalog(string variation)
    {
        var rows = Admitted.ToArray();
        rows = variation switch
        {
            "forged" => ReplaceFirst(rows, PasswordComplexity().Id, row => row with { Id = "X999" }),
            "missing" => rows[..^1],
            "reordered" => rows.Reverse().ToArray(),
            "duplicated" => ReplaceFirst(rows, PasswordComplexity().Id, _ => rows[0]),
            _ => throw new InvalidOperationException("Unsupported test variation."),
        };
        Assert.Throws<InvalidDataException>(() => SecurityExportReader.Parse(ExportFixture(), rows));
    }

    /// <summary>Invalid principal elements must remain unknown rather than throwing an exception.</summary>
    [Fact]
    public void NullSidInSecurityRightsObservationIsUnknown()
    {
        var observed = SecurityPolicyReader.FormatRights(new string[] { null! });
        Assert.False(observed.Known);
    }

    /// <summary>An ordinary security identifier remains a valid canonical observation.</summary>
    [Fact]
    public void ValidSecurityRightsObservationIsKnown()
    {
        var observed = SecurityPolicyReader.FormatRights(ValidSecuritySid);
        Assert.True(observed.Known);
        Assert.Equal("*S-1-5-18", observed.Display);
    }

    private static CatalogEntry PasswordComplexity() => Admitted.Single(
        row => string.Equals(row.Kind, "Security", StringComparison.Ordinal) &&
            string.Equals(row.Name, "PasswordComplexity", StringComparison.Ordinal));

    private static byte[] ExportFixture()
    {
        var header = Encoding.Unicode.GetPreamble();
        var body = Encoding.Unicode.GetBytes("[System Access]\r\nPasswordComplexity=1\r\n");
        return [.. header, .. body];
    }

    private static CatalogEntry[] ReplaceFirst(CatalogEntry[] rows, string id, Func<CatalogEntry, CatalogEntry> edit)
    {
        int index = Array.FindIndex(rows, row => string.Equals(row.Id, id, StringComparison.Ordinal));
        if (index < 0)
        {
            throw new InvalidOperationException("Expected original security control missing.");
        }

        rows[index] = edit(rows[index]);
        return rows;
    }
}
