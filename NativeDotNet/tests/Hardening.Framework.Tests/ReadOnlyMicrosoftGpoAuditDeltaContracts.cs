// <copyright file="ReadOnlyMicrosoftGpoAuditDeltaContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Source-only Microsoft baseline audit comparison is never a Windows remediation plan.</summary>
public sealed class ReadOnlyMicrosoftGpoAuditDeltaContracts
{
    private static readonly Guid A = Guid.Parse("11111111-1111-4111-8111-111111111111");
    private static readonly Guid B = Guid.Parse("22222222-2222-4222-8222-222222222222");
    private static readonly Guid C = Guid.Parse("33333333-3333-4333-8333-333333333333");

    /// <summary>Matches all original rule GUIDs without claiming local compliance.</summary>
    [Fact]
    public void TwoIdenticalCopiedSourcesAreSameValueWithoutApproval()
    {
        var left = new MicrosoftGpoAuditPreview([Candidate(A, "3"), Candidate(B, "1")]);
        var right = new MicrosoftGpoAuditPreview([Candidate(A, "3"), Candidate(B, "1")]);
        MicrosoftGpoAuditDeltaPreview diff = ReadOnlyMicrosoftGpoAuditDelta.Compare(left, right);
        Assert.Equal(2, diff.Rows.Count);
        Assert.All(diff.Rows, row => Assert.Equal("SameValue", row.Disposition));
        Assert.False(diff.MayApply);
        Assert.False(diff.SourceIndependentlyVerified);
        Assert.False(diff.EffectiveComplianceKnown);
    }

    /// <summary>Source version changes stay typed, distinct and visible without an Apply mapping.</summary>
    [Fact]
    public void AddedRemovedAndChangedValuesRemainDistinctAndNoPoliciesAreApplied()
    {
        var left = new MicrosoftGpoAuditPreview([Candidate(A, "1"), Candidate(B, "3")]);
        var right = new MicrosoftGpoAuditPreview([Candidate(A, "2"), Candidate(C, "0")]);
        MicrosoftGpoAuditDeltaPreview result = ReadOnlyMicrosoftGpoAuditDelta.Compare(left, right);
        Assert.Equal(3, result.Rows.Count);
        Assert.Equal("ChangedValue", result.Rows.Single(x => x.SubcategoryId == A).Disposition);
        Assert.Equal("1", result.Rows.Single(x => x.SubcategoryId == A).PreviousSetting);
        Assert.Equal("2", result.Rows.Single(x => x.SubcategoryId == A).NextSetting);
        Assert.Equal("RemovedInNext", result.Rows.Single(x => x.SubcategoryId == B).Disposition);
        Assert.Null(result.Rows.Single(x => x.SubcategoryId == B).NextSetting);
        Assert.Equal("AddedInNext", result.Rows.Single(x => x.SubcategoryId == C).Disposition);
        Assert.Null(result.Rows.Single(x => x.SubcategoryId == C).PreviousSetting);
        Assert.False(result.MayApply);
    }

    /// <summary>Even a source label-only change is not silently considered identical.</summary>
    [Fact]
    public void SourceNameChangeIsSeparateFromTypedSettingChange()
    {
        var prior = new MicrosoftGpoAuditPreview([Candidate(A, "1", "Old name")]);
        var newer = new MicrosoftGpoAuditPreview([Candidate(A, "1", "New name")]);
        Assert.Equal("LabelChanged", Assert.Single(ReadOnlyMicrosoftGpoAuditDelta.Compare(prior, newer).Rows).Disposition);
    }

    /// <summary>Reused GUIDs, including known duplicate dispositions, cannot grant comparison trust.</summary>
    [Fact]
    public void DuplicateSourceIdentityIsRejected()
    {
        var old = new MicrosoftGpoAuditPreview([Candidate(A, "1"), Candidate(A, "2")]);
        var valid = new MicrosoftGpoAuditPreview([Candidate(A, "1")]);
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoAuditDelta.Compare(old, valid));
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoAuditDelta.Compare(
            valid, new MicrosoftGpoAuditPreview(
                [Candidate(A, "1") with { Disposition = "DuplicateSourceIdentity" }])));
    }

    /// <summary>Invalid source audit values and missing inputs remain fail-closed.</summary>
    [Fact]
    public void InvalidValuesAndMissingSourceCannotBeCompared()
    {
        var valid = new MicrosoftGpoAuditPreview([Candidate(A, "1")]);
        Assert.Throws<ArgumentNullException>(() => ReadOnlyMicrosoftGpoAuditDelta.Compare(null!, valid));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyMicrosoftGpoAuditDelta.Compare(valid, null!));
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoAuditDelta.Compare(
            valid, new MicrosoftGpoAuditPreview([Candidate(A, "99")])));
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoAuditDelta.Compare(
            valid, new MicrosoftGpoAuditPreview([])));
    }

    private static MicrosoftGpoAuditCandidate Candidate(
        Guid id, string setting, string name = "Synthetic audit source") =>
        new(id, name, setting, null, "Unmapped");
}
