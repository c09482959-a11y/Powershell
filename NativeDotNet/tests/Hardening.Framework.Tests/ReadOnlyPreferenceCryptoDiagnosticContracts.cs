// <copyright file="ReadOnlyPreferenceCryptoDiagnosticContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Real same-user crypto diagnostic and negative status reporting, without disk writes.</summary>
public sealed class ReadOnlyPreferenceCryptoDiagnosticContracts
{
    /// <summary>Verifies actual current windows user diagnostic proves round trip and three rejections.</summary>
    [Fact]
    public void ActualCurrentWindowsUserDiagnosticProvesRoundTripAndThreeRejections()
    {
        PreferenceCryptoDiagnosticReport evidence = ReadOnlyPreferenceCryptoDiagnostic.RunCurrentUser();
        Assert.True(evidence.SameUserRoundtripPassed);
        Assert.True(evidence.CorruptedCiphertextRejected);
        Assert.True(evidence.CorruptedWrappedKeyRejected);
        Assert.True(evidence.IncorrectGenerationRejected);
        Assert.False(evidence.PersistenceAuthorized);
        Assert.Contains(
            "Cross-user access and durable custody have NOT been qualified.",
            ReadOnlyPreferenceCryptoDiagnostic.Format(evidence),
            StringComparison.Ordinal);
    }

    /// <summary>Verifies falsified persistence authority is rejected even if all tests are positive.</summary>
    [Fact]
    public void FalsifiedPersistenceAuthorityIsRejectedEvenIfAllTestsArePositive()
    {
        var forged = new PreferenceCryptoDiagnosticReport(true, true, true, true, true);
        string result = ReadOnlyPreferenceCryptoDiagnostic.Format(forged);
        Assert.Contains("No qualifying", result, StringComparison.Ordinal);
        Assert.DoesNotContain("checks passed", result, StringComparison.Ordinal);
        Assert.Contains("never permits Settings Save", result, StringComparison.Ordinal);
    }

    /// <summary>Verifies any failed protection check does not report readiness.</summary>
    /// <param name="roundtrip">The roundtrip input provided to AnyFailedProtectionCheckDoesNotReportReadiness for isolated contract validation.</param>
    /// <param name="tag">The tag input provided to AnyFailedProtectionCheckDoesNotReportReadiness for isolated contract validation.</param>
    /// <param name="wrapped">The wrapped input provided to AnyFailedProtectionCheckDoesNotReportReadiness for isolated contract validation.</param>
    /// <param name="generation">The generation input provided to AnyFailedProtectionCheckDoesNotReportReadiness for isolated contract validation.</param>
    [Theory]
    [InlineData(false, true, true, true)]
    [InlineData(true, false, true, true)]
    [InlineData(true, true, false, true)]
    [InlineData(true, true, true, false)]
    [InlineData(false, false, false, false)]
    public void AnyFailedProtectionCheckDoesNotReportReadiness(
        bool roundtrip, bool tag, bool wrapped, bool generation)
    {
        var report = new PreferenceCryptoDiagnosticReport(roundtrip, tag, wrapped, generation, false);
        string text = ReadOnlyPreferenceCryptoDiagnostic.Format(report);
        Assert.Contains("checks failed", text, StringComparison.Ordinal);
        Assert.DoesNotContain("checks passed", text, StringComparison.Ordinal);
    }

    /// <summary>Verifies null evidence is never considered approval.</summary>
    [Fact]
    public void NullEvidenceIsNeverConsideredApproval()
    {
        string status = ReadOnlyPreferenceCryptoDiagnostic.Format(null);
        Assert.Contains("No qualifying", status, StringComparison.Ordinal);
        Assert.Contains("never permits Settings Save", status, StringComparison.Ordinal);
    }

    /// <summary>Verifies diagnostic requires no preference directory or live policy.</summary>
    [Fact]
    public void DiagnosticRequiresNoPreferenceDirectoryOrLivePolicy()
    {
        string absent = Path.Combine(
            AppContext.BaseDirectory, "nonexistent-user-crypto-diagnostic-" + Guid.NewGuid().ToString("N"));
        Assert.False(Directory.Exists(absent));
        var report = ReadOnlyPreferenceCryptoDiagnostic.RunCurrentUser();
        Assert.False(report.PersistenceAuthorized);
        Assert.False(Directory.Exists(absent));
    }
}
