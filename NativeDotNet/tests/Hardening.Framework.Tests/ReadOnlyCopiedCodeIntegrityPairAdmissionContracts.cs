// <copyright file="ReadOnlyCopiedCodeIntegrityPairAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Read-only copied event comparisons reject same-handle evidence and unqualified identities.</summary>
public sealed class ReadOnlyCopiedCodeIntegrityPairAdmissionContracts
{
    /// <summary>Choosing the same file twice fails closed even if the two observations have different sizes.</summary>
    [Fact]
    public void SameOpenedFileObjectIsRejectedDespiteDifferentLengthAndAclStatus()
    {
        HandleFileEvidence first = Evidence(71, 4021, 35, true);
        HandleFileEvidence second = Evidence(71, 4021, 40, false);
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegrityPairAdmission.RequireDistinctOpenedFileObjects(first, second));
    }

    /// <summary>Two opened identities from the same volume can be compared without provenance claims.</summary>
    [Fact]
    public void DifferentOpenedFileIndicesOnSameVolumeAreAdmitted()
    {
        Assert.Null(Record.Exception(() =>
            ReadOnlyCopiedCodeIntegrityPairAdmission.RequireDistinctOpenedFileObjects(
            Evidence(71, 4021, 35, false),
            Evidence(71, 4022, 35, false))));
    }

    /// <summary>The same index on different volumes does not identify the same filesystem object.</summary>
    [Fact]
    public void SameFileIndexOnDistinctVolumesIsAdmitted()
    {
        Assert.Null(Record.Exception(() =>
            ReadOnlyCopiedCodeIntegrityPairAdmission.RequireDistinctOpenedFileObjects(
            Evidence(71, 4021, 35, false),
            Evidence(72, 4021, 35, false))));
    }

    /// <summary>Unknown or multiply linked file identities cannot establish two distinct sources.</summary>
    [Fact]
    public void ZeroFileIndexAndMultipleLinksAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegrityPairAdmission.RequireDistinctOpenedFileObjects(
                Evidence(71, 0, 35, false), Evidence(72, 4021, 35, false)));
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegrityPairAdmission.RequireDistinctOpenedFileObjects(
                Evidence(71, 4021, 35, false), new(72, 4021, 2, 35, new(false, "not trusted"))));
    }

    /// <summary>Null identity evidence fails explicitly rather than falling back to path comparisons.</summary>
    [Fact]
    public void NullHandleEvidenceIsRejected()
    {
        Assert.Throws<ArgumentNullException>(() =>
            ReadOnlyCopiedCodeIntegrityPairAdmission.RequireDistinctOpenedFileObjects(
                null!, Evidence(71, 4021, 35, false)));
        Assert.Throws<ArgumentNullException>(() =>
            ReadOnlyCopiedCodeIntegrityPairAdmission.RequireDistinctOpenedFileObjects(
                Evidence(71, 4021, 35, false), null!));
    }

    private static HandleFileEvidence Evidence(uint volume, ulong index, ulong length, bool aclAccepted) =>
        new(volume, index, 1, length, new(aclAccepted, "Copied source metadata only."));
}
