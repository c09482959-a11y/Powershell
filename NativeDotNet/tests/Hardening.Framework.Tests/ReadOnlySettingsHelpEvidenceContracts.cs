// <copyright file="ReadOnlySettingsHelpEvidenceContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Independent immutable offline Settings Help, catalog integrity and release-denial contracts.</summary>
public sealed class ReadOnlySettingsHelpEvidenceContracts
{
    /// <summary>Read the actual digest-verified embedded guide rather than fabricated placeholder text.</summary>
    [Fact]
    public void ActualEmbeddedGuideIsUsed()
    {
        var report = ReadOnlySettingsHelpEvidence.Read(Catalog.LoadEmbedded());
        Assert.Equal(4, report.Count);
        Assert.Contains(RuleHelp.LoadEmbedded().Guide, report[0], StringComparison.Ordinal);
        Assert.Contains("Verified embedded offline user guide", report[0], StringComparison.Ordinal);
    }

    /// <summary>All 342 original embedded help articles and exact controls remain available.</summary>
    [Fact]
    public void EveryOriginalHelpArticleRemainsAdmitted()
    {
        var catalog = Catalog.LoadEmbedded();
        RuleHelp help = RuleHelp.LoadEmbedded();
        Assert.Equal(342, help.Count);
        Assert.All(catalog, rule => Assert.NotNull(help.Find(rule.Id)));
        Assert.Contains(
            "Digest-verified original help articles=342",
            ReadOnlySettingsHelpEvidence.Read(catalog)[1],
            StringComparison.Ordinal
        );
    }

    /// <summary>Opening Help never turns informational text into a privileged compliance verdict.</summary>
    [Fact]
    public void HelpExplicitlyPreservesUnknownComplianceAndBlockedActions()
    {
        var report = ReadOnlySettingsHelpEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("Effective compliance: Unknown", report[2], StringComparison.Ordinal);
        Assert.Contains("Apply, Reset to Windows Defaults", report[2], StringComparison.Ordinal);
        Assert.Contains("persistent Save and baseline imports remain blocked", report[2], StringComparison.Ordinal);
        Assert.Contains("independently admitted=0", report[3], StringComparison.Ordinal);
    }

    /// <summary>Missing canonical security source must never report a healthy Help panel.</summary>
    [Fact]
    public void MissingCanonicalCatalogIsRejected()
    {
        Assert.Throws<ArgumentNullException>(() => ReadOnlySettingsHelpEvidence.Read(null!));
    }

    /// <summary>Truncated or reordered exact catalog fails closed despite valid embedded help.</summary>
    [Fact]
    public void AlteredCatalogFailsClosed()
    {
        var source = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() => ReadOnlySettingsHelpEvidence.Read(source.Take(5).ToArray()));
        Assert.Throws<InvalidDataException>(() => ReadOnlySettingsHelpEvidence.Read(source.Reverse().ToArray()));
    }
}
