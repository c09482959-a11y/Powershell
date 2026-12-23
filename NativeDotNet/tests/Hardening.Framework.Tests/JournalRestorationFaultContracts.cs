// <copyright file="JournalRestorationFaultContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Independent read-only recovery-after-fault checks on disposable journal files.</summary>
public sealed class JournalRestorationFaultContracts
{
    /// <summary>Every torn, missing, substituted or interrupted journal rejects advancement until exact restoration.</summary>
    /// <param name="fault">The isolated storage-fault boundary being exercised.</param>
    [Theory]
    [InlineData("bit-flip")]
    [InlineData("truncate")]
    [InlineData("append")]
    [InlineData("empty")]
    [InlineData("missing")]
    [InlineData("directory-substitution")]
    [InlineData("oversized-sparse")]
    [InlineData("journal-pending")]
    [InlineData("original-pending")]
    public void DamagedJournalRejectsChangeAndRestoredEvidenceReopens(string fault)
    {
        using var fixture = new JournalFaultFixture("Hardening-JournalFault-");
        fixture.InjectJournalFault(fault);
        fixture.AssertJournalFaultRejected(fault);
        fixture.RestoreJournalAndAssert();
    }

    /// <summary>Corrupt, substitute, or remove immutable original-state evidence and require exact restoration.</summary>
    /// <param name="fault">Which isolated original artifact to damage without any host policy write.</param>
    [Theory]
    [InlineData("snapshot-bit-flip")]
    [InlineData("snapshot-truncate")]
    [InlineData("snapshot-append")]
    [InlineData("snapshot-missing")]
    [InlineData("snapshot-directory")]
    [InlineData("requirement-bit-flip")]
    [InlineData("requirement-truncate")]
    [InlineData("requirement-missing")]
    [InlineData("requirement-directory")]
    public void DamagedOriginalArtifactsRejectAdvancementUntilExactRestoration(string fault)
    {
        using var fixture = new JournalFaultFixture("Hardening-OriginalFault-");
        fixture.InjectOriginalArtifactFault(fault);
        fixture.AssertOriginalArtifactFaultRejected(fault);
        fixture.RestoreOriginalArtifactAndAssert();
    }
}