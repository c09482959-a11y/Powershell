// <copyright file="NonAuthorizingDiagnosticsContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Checks that all read-only engineering observations have no mutation authority.</summary>
public sealed class NonAuthorizingDiagnosticsContracts
{
    /// <summary>No reconciliation classification can grant permission to apply or reset Windows policy.</summary>
    [Fact]
    public void EveryReconciliationClassificationExplicitlyDeniesExecution()
    {
        foreach (var status in Enum.GetValues<RegistryPolReconciliationStatus>())
        {
            var diagnostic = new RegistryPolReconciliationDiagnostic(
                status,
                RegistryPolObservedState.Unknown,
                VerifiedPrefixLength: 0,
                ReportedCommitted: status == RegistryPolReconciliationStatus.ReportedCommitMatchesProposal,
                JournalRequiresReconciliation: status != RegistryPolReconciliationStatus.OriginalUnchanged);
            Assert.Equal(status, diagnostic.Status);
            Assert.Equal(RegistryPolObservedState.Unknown, diagnostic.Observed);
            Assert.Equal(0, diagnostic.VerifiedPrefixLength);
            Assert.False(RegistryPolReconciliationDiagnostic.ExecutionAuthorized);
        }
    }

    /// <summary>Neither diagnostic type exposes a mutable execution-permission field.</summary>
    [Fact]
    public void DiagnosticAndRehearsalAuthorizationFieldsAreImmutable()
    {
        var diagnosticField = typeof(RegistryPolReconciliationDiagnostic).GetField(
            nameof(RegistryPolReconciliationDiagnostic.ExecutionAuthorized));
        Assert.NotNull(diagnosticField);
        Assert.True(diagnosticField.IsLiteral);
        Assert.True(diagnosticField.IsStatic);
        Assert.False((bool)diagnosticField.GetRawConstantValue()!);

        var rehearsalField = typeof(RegistryPolTransactionRehearsal).GetField(
            nameof(RegistryPolTransactionRehearsal.ExecutionAuthorized));
        Assert.NotNull(rehearsalField);
        Assert.True(rehearsalField.IsLiteral);
        Assert.True(rehearsalField.IsStatic);
        Assert.False((bool)rehearsalField.GetRawConstantValue()!);
    }
}
