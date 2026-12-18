// <copyright file="NonAuthorizingDiagnosticsContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Application;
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
            Assert.False(diagnostic.ExecutionAuthorized);
        }
    }

    /// <summary>Neither diagnostic type exposes a writable execution-permission property.</summary>
    [Fact]
    public void DiagnosticAndRehearsalAuthorizationPropertiesAreImmutable()
    {
        var diagnosticProperty = typeof(RegistryPolReconciliationDiagnostic).GetProperty(
            nameof(RegistryPolReconciliationDiagnostic.ExecutionAuthorized));
        Assert.NotNull(diagnosticProperty);
        Assert.False(diagnosticProperty.CanWrite);

        var rehearsalProperty = typeof(RegistryPolTransactionRehearsal).GetProperty(
            nameof(RegistryPolTransactionRehearsal.ExecutionAuthorized));
        Assert.NotNull(rehearsalProperty);
        Assert.False(rehearsalProperty.CanWrite);
    }
}
