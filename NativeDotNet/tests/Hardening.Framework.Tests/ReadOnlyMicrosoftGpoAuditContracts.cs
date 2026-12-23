// <copyright file="ReadOnlyMicrosoftGpoAuditContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Real seven-column Microsoft baseline CSV has no native audit-policy write authority.</summary>
public sealed class ReadOnlyMicrosoftGpoAuditContracts
{
    private const string Header = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n";
    private static readonly CatalogEntry Known = Catalog.LoadEmbedded().First(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal));

    /// <summary>A source-format exact setting remains an unapproved value candidate.</summary>
    [Fact]
    public void OfficialSevenColumnSchemaKeepsCatalogCandidateUnapproved()
    {
        string label = Known.Value switch
        {
            "0" => "No Auditing",
            "1" => "Success",
            "2" => "Failure",
            "3" => "Success and Failure",
            _ => throw new InvalidOperationException("Unexpected catalog audit value."),
        };
        var report = ReadOnlyMicrosoftGpoAuditPreview.Parse(Build(Known.Key, label, Known.Value));
        var row = Assert.Single(report.Records);
        Assert.Equal(Known.Id, row.LocalCatalogId);
        Assert.Equal("ExactTypedCandidate", row.Disposition);
        Assert.False(report.MayApply);
        Assert.False(report.SourceIndependentlyVerified);
    }

    /// <summary>Different source settings for the same audit GUID remain visible.</summary>
    [Fact]
    public void DesiredValueDisagreementCannotBeApproved()
    {
        var report = ReadOnlyMicrosoftGpoAuditPreview.Parse(Build(Known.Key, "Success and Failure", "3"));
        Assert.Equal(string.Equals(Known.Value, "3", StringComparison.Ordinal) ? "ExactTypedCandidate" : "DesiredValueMismatch", Assert.Single(report.Records).Disposition);
        Assert.False(report.MayApply);
    }

    /// <summary>Unknown audit identities remain present in source evidence.</summary>
    [Fact]
    public void UnknownAuditGuidIsRetainedAsUnmapped()
    {
        var report = ReadOnlyMicrosoftGpoAuditPreview.Parse(Build(Guid.NewGuid().ToString("B"), "Success", "1"));
        Assert.Equal("Unmapped", Assert.Single(report.Records).Disposition);
    }

    /// <summary>Duplicate source GUID rows both become ambiguous and never map positively.</summary>
    [Fact]
    public void DuplicateAuditGuidMarksBothSourceRows()
    {
        string csv = Header + Row(Known.Key, "Success", "1") + Row(Known.Key, "Success", "1");
        var report = ReadOnlyMicrosoftGpoAuditPreview.Parse(csv);
        Assert.Equal(2, report.Records.Count);
        Assert.All(report.Records, r => Assert.Equal("DuplicateSourceIdentity", r.Disposition));
    }

    /// <summary>Seven-column package format must not accept six-column live auditpol output.</summary>
    [Fact]
    public void SixColumnLiveAuditReportCannotMasqueradeAsMicrosoftSource()
    {
        string csv = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\n";
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoAuditPreview.Parse(csv));
    }

    /// <summary>Machine-bound live reports cannot be imported as a portable official baseline.</summary>
    [Fact]
    public void HostBoundSourceIsRejected()
    {
        string csv = Build(Known.Key, "Success", "1").Replace("\r\n,System,", "\r\nDESKTOP,System,", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoAuditPreview.Parse(csv));
    }

    /// <summary>A non-System audit target cannot silently change source scope.</summary>
    [Fact]
    public void NonSystemScopeIsRejected()
    {
        string csv = Build(Known.Key, "Success", "1").Replace(",System,", ",User,", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoAuditPreview.Parse(csv));
    }

    /// <summary>Disagreeing human and numeric audit settings are rejected.</summary>
    [Fact]
    public void NumericAuditValueMismatchIsRejected()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoAuditPreview.Parse(Build(Known.Key, "Success", "3")));
    }

    /// <summary>Unbounded source CSV is rejected without changing host policy.</summary>
    [Fact]
    public void OversizedAuditSourceIsRejected()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoAuditPreview.Parse(new string('x', 250001)));
    }

    private static string Row(string id, string setting, string number) =>
        ",System,Audit test," + id + "," + setting + ",," + number + "\r\n";

    private static string Build(string id, string setting, string number) => Header + Row(id, setting, number);
}
