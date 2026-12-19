// <copyright file="SelectionReconciliationAdversarialContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Exercises fail-closed selection and recovery boundaries using the mutation test project's xUnit runner.</summary>
public sealed class SelectionReconciliationAdversarialContracts
{
    /// <summary>A single nonqualified control must produce the mandatory individual-approval blocker.</summary>
    [Fact]
    public void UnqualifiedSelectedControlCannotBypassIndividualApproval()
    {
        var plan = SelectionReconciliation.Build(Catalog.LoadEmbedded(), Ids("R001"), Ids(), pending: false, build: 26300);
        Assert.Contains(plan.Blockers, reason => reason.StartsWith("REV005", StringComparison.Ordinal));
        Assert.Contains(plan.Blockers, reason => reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>An empty selection does not invent a policy-specific qualification failure.</summary>
    [Fact]
    public void EmptySelectionNeverInventsAnIndividualQualificationBlocker()
    {
        var plan = SelectionReconciliation.Build(Catalog.LoadEmbedded(), Ids(), Ids(), pending: false, build: 26300);
        Assert.DoesNotContain(plan.Blockers, reason => reason.StartsWith("REV005", StringComparison.Ordinal));
        Assert.Empty(plan.Controls);
        Assert.Single(plan.Blockers);
    }

    /// <summary>Every BitLocker passphrase configuration conflicts with a selected FIPS requirement.</summary>
    /// <param name="bitlockerPolicyId">The exact conflicting catalog identity.</param>
    [Theory]
    [InlineData("R105")]
    [InlineData("R112")]
    [InlineData("R131")]
    public void FipsAndEveryBitLockerPassphraseControlMustConflict(string bitlockerPolicyId)
    {
        var plan = SelectionReconciliation.Build(
            Catalog.LoadEmbedded(), Ids("R219", bitlockerPolicyId), Ids(), pending: false, build: 26300);
        Assert.Contains(plan.Blockers, reason =>
            string.Equals(reason, "FIPS and BitLocker password/passphrase conflict.", StringComparison.Ordinal));
    }

    /// <summary>Neither side by itself implies an unrelated FIPS/BitLocker cross-control conflict.</summary>
    /// <param name="singlePolicyId">The independently selected FIPS or BitLocker catalog identity.</param>
    [Theory]
    [InlineData("R219")]
    [InlineData("R105")]
    [InlineData("R112")]
    [InlineData("R131")]
    public void OneSideOfFipsAndBitLockerDoesNotCreateCrossControlConflict(string singlePolicyId)
    {
        var plan = SelectionReconciliation.Build(
            Catalog.LoadEmbedded(), Ids(singlePolicyId), Ids(), pending: false, build: 26300);
        Assert.DoesNotContain(plan.Blockers, reason =>
            string.Equals(reason, "FIPS and BitLocker password/passphrase conflict.", StringComparison.Ordinal));
    }

    /// <summary>Independent selected fixed-volume and IPv6 controls retain their special safety prerequisites.</summary>
    [Fact]
    public void FixedVolumeEncryptionAndIpv6AlwaysRequireSeparateQualification()
    {
        var plan = SelectionReconciliation.Build(
            Catalog.LoadEmbedded(), Ids("R108", "C001"), Ids(), pending: false, build: 26300);
        Assert.Contains(plan.Blockers, reason =>
            string.Equals(reason, "Fixed data volume encryption and recovery prerequisites require verification.", StringComparison.Ordinal));
        Assert.Contains(plan.Blockers, reason =>
            string.Equals(reason, "IPv6 custom-only separate confirmation and isolated recovery required.", StringComparison.Ordinal));
        Assert.Contains(plan.Blockers, reason => reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>Unsupported builds block a control whether it is selected or already managed.</summary>
    /// <param name="selected">Whether the unsupported control is explicitly selected rather than only managed.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SelectedOrPreviouslyManagedUnsupportedControlRequiresBuildBlocker(bool selected)
    {
        var catalog = Catalog.LoadEmbedded();
        var unsupported = catalog.First(row => row.MinBuild == 22621);
        var selection = selected ? Ids(unsupported.Id) : Ids();
        var managed = selected ? Ids() : Ids(unsupported.Id);
        var plan = SelectionReconciliation.Build(catalog, selection, managed, pending: false, build: 22620);
        Assert.Contains(plan.Blockers, reason =>
            string.Equals(reason, unsupported.Id + ": unsupported build.", StringComparison.Ordinal));
    }

    /// <summary>Other unsupported controls do not create blockers unless explicitly selected or managed.</summary>
    [Fact]
    public void UnmanagedUnselectedControlsDoNotProduceUnrelatedBuildBlockers()
    {
        var plan = SelectionReconciliation.Build(Catalog.LoadEmbedded(), Ids(), Ids(), pending: false, build: 22620);
        Assert.DoesNotContain(plan.Blockers, reason => reason.Contains(": unsupported build.", StringComparison.Ordinal));
    }

    /// <summary>A missing managed scope and pending journal never invent executable planned controls.</summary>
    [Fact]
    public void UnknownManagedScopeAndPendingOperationMustRemainNonAuthorizing()
    {
        var plan = SelectionReconciliation.Build(
            Catalog.LoadEmbedded(), Ids("R001"), managed: null, pending: true, build: 26300);
        Assert.Empty(plan.Controls);
        Assert.Contains(plan.Blockers, reason => reason.StartsWith("Managed policy IDs unavailable", StringComparison.Ordinal));
        Assert.Contains(plan.Blockers, reason => reason.StartsWith("Pending policy operation", StringComparison.Ordinal));
        Assert.Contains(plan.Blockers, reason => reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>The selected/managed union preserves exact prior management and canonical adapter order.</summary>
    [Fact]
    public void ManagedUnionPreservesSelectedAndRestoredIdentitiesInCanonicalOrder()
    {
        var plan = SelectionReconciliation.Build(
            Catalog.LoadEmbedded(), Ids("R001", "A001", "L001"), Ids("R001", "S001", "L002"), pending: false, build: 26300);
        Assert.Equal(5, plan.Controls.Count);
        Assert.Equal(PlannedDisposition.PreviouslyManagedSelected, plan.Controls.Single(row => string.Equals(row.Id, "R001", StringComparison.Ordinal)).Disposition);
        Assert.Equal(PlannedDisposition.NewlySelected, plan.Controls.Single(row => string.Equals(row.Id, "A001", StringComparison.Ordinal)).Disposition);
        Assert.Equal(PlannedDisposition.RestorePreviouslyManaged, plan.Controls.Single(row => string.Equals(row.Id, "S001", StringComparison.Ordinal)).Disposition);
        Assert.DoesNotContain(plan.Controls, row => string.Equals(row.Id, "R002", StringComparison.Ordinal));
        Assert.Equal<string>(["R001", "S001", "A001"], plan.Controls.Take(3).Select(row => row.Id), StringComparer.Ordinal);
    }

    /// <summary>Unknown selected, unknown managed and duplicated catalog identities are rejected before classification.</summary>
    [Fact]
    public void UnknownAndDuplicateIdentitiesAreRejectedBeforeAnyPlanning()
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() => SelectionReconciliation.Build(
            catalog, Ids("R999"), Ids(), pending: false, build: 26300));
        Assert.Throws<InvalidDataException>(() => SelectionReconciliation.Build(
            catalog, Ids(), Ids("R999"), pending: false, build: 26300));
        Assert.Throws<InvalidDataException>(() => SelectionReconciliation.Build(
            [.. catalog, catalog[0]], Ids(), Ids(), pending: false, build: 26300));
    }

    /// <summary>Null catalog input must be rejected with the specific API parameter name before other processing.</summary>
    [Fact]
    public void NullCatalogIsRejectedByNamedPrecondition()
    {
        var failure = Assert.Throws<ArgumentNullException>(() =>
            SelectionReconciliation.Build(null!, Ids(), Ids(), pending: false, build: 26300));
        Assert.Equal("catalog", failure.ParamName);
    }

    /// <summary>Null selected identifiers cannot accidentally be treated as an empty authorization request.</summary>
    [Fact]
    public void NullSelectionIsRejectedByNamedPrecondition()
    {
        var failure = Assert.Throws<ArgumentNullException>(() =>
            SelectionReconciliation.Build(Catalog.LoadEmbedded(), null!, Ids(), pending: false, build: 26300));
        Assert.Equal("selected", failure.ParamName);
    }

    /// <summary>A missing catalog identity must fail closed even when all other IDs are unique and known.</summary>
    [Fact]
    public void MissingCatalogControlIdIsRejectedWithExactDiagnostic()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[0] = catalog[0] with { Id = string.Empty };
        var failure = Assert.Throws<InvalidDataException>(() =>
            SelectionReconciliation.Build(catalog, Ids(), Ids(), pending: false, build: 26300));
        Assert.Equal("Missing catalog control identity.", failure.Message);
    }

    /// <summary>A null element in an otherwise canonical catalog must not be dereferenced or admitted.</summary>
    [Fact]
    public void NullCatalogRowIsRejectedWithExactDiagnostic()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[0] = null!;
        var failure = Assert.Throws<InvalidDataException>(() =>
            SelectionReconciliation.Build(catalog, Ids(), Ids(), pending: false, build: 26300));
        Assert.Equal("Missing catalog control identity.", failure.Message);
    }

    /// <summary>Unknown selected or managed identities must preserve the exact admission diagnostic.</summary>
    /// <param name="unknownIsManaged">True when the bad ID appears in the protected managed scope.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void UnknownSelectedAndManagedIdsPreserveExactDiagnostic(bool unknownIsManaged)
    {
        var selected = unknownIsManaged ? Ids() : Ids("R999");
        var managed = unknownIsManaged ? Ids("R999") : Ids();
        var failure = Assert.Throws<InvalidDataException>(() =>
            SelectionReconciliation.Build(Catalog.LoadEmbedded(), selected, managed, pending: false, build: 26300));
        Assert.Equal("Unknown or duplicate control identity.", failure.Message);
    }

    /// <summary>Unknown managed scope does not synthesize unsupported-build blockers for unselected controls.</summary>
    [Fact]
    public void UnknownManagedScopeDoesNotInventUnrelatedBuildBlockers()
    {
        var plan = SelectionReconciliation.Build(
            Catalog.LoadEmbedded(), Ids(), managed: null, pending: false, build: 22620);
        Assert.DoesNotContain(plan.Blockers, reason =>
            reason.EndsWith(": unsupported build.", StringComparison.Ordinal));
    }

    /// <summary>A local action must sort ahead of an unknown adapter kind even if the unknown row occurs first.</summary>
    [Fact]
    public void LocalAdapterPrecedesUnknownKindInStablePlanOrdering()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        var index = Array.FindIndex(catalog, row => string.Equals(row.Id, "R001", StringComparison.Ordinal));
        Assert.True(index >= 0);
        catalog[index] = catalog[index] with { Kind = "Unexpected" };
        var plan = SelectionReconciliation.Build(catalog, Ids("R001", "L001"), Ids(), pending: false, build: 26300);
        Assert.Equal<string>(["L001", "R001"], plan.Controls.Select(row => row.Id), StringComparer.Ordinal);
    }

    /// <summary>Creates an exact, ordinal policy-identity set without case-insensitive admission.</summary>
    /// <param name="values">Control identifiers to include.</param>
    /// <returns>A fresh independent policy identity set.</returns>
    private static HashSet<string> Ids(params string[] values) => new(values, StringComparer.Ordinal);
}
