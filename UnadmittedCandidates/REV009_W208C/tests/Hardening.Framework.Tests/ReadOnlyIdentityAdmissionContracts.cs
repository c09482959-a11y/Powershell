// <copyright file="ReadOnlyIdentityAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Windows;
using Xunit;

/// <summary>Fail-closed evidence admission tests for audit catalog rows and guest account identities.</summary>
public sealed class ReadOnlyIdentityAdmissionContracts
{
    private static readonly CatalogEntry Audit = Catalog.LoadEmbedded().First(
        row => string.Equals(row.Kind, "Audit", StringComparison.Ordinal));

    private static readonly AccountObservation Guest = new(
        "S-1-5-21-1-2-3-501", "HOST", Local: true, Disabled: true);

    /// <summary>Rejects every mutated authentic audit control before querying native policy.</summary>
    /// <param name="variation">The untrusted row variation.</param>
    [Theory]
    [InlineData("Id")]
    [InlineData("Key")]
    [InlineData("Name")]
    [InlineData("Value")]
    [InlineData("Tier")]
    [InlineData("Category")]
    public void ForgedAuditCatalogRowIsExplicitlyUnadmitted(string variation)
    {
        var forged = variation switch
        {
            "Id" => Audit with { Id = "X999" },
            "Key" => Audit with { Key = Guid.Empty.ToString() },
            "Name" => Audit with { Name = "FORGED" },
            "Value" => Audit with { Value = "FORGED" },
            "Tier" => Audit with { Tier = "Custom" },
            "Category" => Audit with { Category = "FORGED" },
            _ => throw new InvalidOperationException("Unsupported test variation."),
        };
        var result = AuditPolicyReader.Observe(forged);
        Assert.False(result.Known);
        Assert.Equal("Unknown - unadmitted audit control", result.Display);
    }

    /// <summary>An authentic catalog row can enter the read-only audit adapter.</summary>
    [Fact]
    public void AuthenticAuditCatalogRowPassesAdmission()
    {
        var result = AuditPolicyReader.Observe(Audit);
        Assert.NotEqual("Unknown - unadmitted audit control", result.Display, StringComparer.Ordinal);
    }

    /// <summary>Malformed account rows or machine identities cannot become known account evidence.</summary>
    /// <param name="variation">The invalid account observation.</param>
    [Theory]
    [InlineData("NullRow")]
    [InlineData("NullDomain")]
    [InlineData("NullSid")]
    [InlineData("EmptyMachine")]
    [InlineData("WhitespaceMachine")]
    [InlineData("NullMachine")]
    public void MalformedGuestEvidenceIsExplicitlyUnknown(string variation)
    {
        AccountObservation[] rows = variation switch
        {
            "NullRow" => [null!],
            "NullDomain" => [Guest with { Domain = null! }],
            "NullSid" => [Guest with { Sid = null! }],
            "EmptyMachine" => [Guest with { Domain = string.Empty }],
            "WhitespaceMachine" => [Guest with { Domain = " " }],
            "NullMachine" => [Guest],
            _ => throw new InvalidOperationException("Unsupported test variation."),
        };
        string machine = variation switch
        {
            "EmptyMachine" => string.Empty,
            "WhitespaceMachine" => " ",
            "NullMachine" => null!,
            _ => "HOST",
        };
        var result = GuestAccountReader.Evaluate(rows, machine);
        Assert.False(result.Known);
        Assert.Equal(
            variation is "NullMachine" or "EmptyMachine" or "WhitespaceMachine"
                ? "Unknown - invalid machine identity"
                : "Unknown - invalid local account identity",
            result.Display);
    }

    /// <summary>Valid local guest RID identity remains a known observation.</summary>
    [Fact]
    public void AuthenticGuestObservationRemainsKnown()
    {
        var result = GuestAccountReader.Evaluate([Guest], "host");
        Assert.True(result.Known);
        Assert.Equal("0", result.Display);
    }
}
