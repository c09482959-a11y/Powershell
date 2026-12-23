// <copyright file="ReadOnlyCopiedCodeIntegritySnapshotContinuityContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Read-only copy comparison rejects replaced and mutated observations.</summary>
public sealed class ReadOnlyCopiedCodeIntegritySnapshotContinuityContracts
{
    /// <summary>Two matching opened file snapshots are admissible for nonauthorizing comparison.</summary>
    [Fact]
    public void ExactMatchingHandleAndBytesAreAdmitted()
    {
        Assert.Null(Record.Exception(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
            Evidence(17, 22, 3),
            new byte[] { 1, 2, 3 },
            Evidence(17, 22, 3),
            new byte[] { 1, 2, 3 })));
    }

    /// <summary>Changed content of the same recorded length is detected.</summary>
    [Fact]
    public void SameLengthChangedBytesAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
                Evidence(17, 22, 3),
                new byte[] { 1, 2, 3 },
                Evidence(17, 22, 3),
                new byte[] { 1, 2, 4 }));
    }

    /// <summary>Replacement by an object with different file index fails closed.</summary>
    [Fact]
    public void DifferentOpenedFileIndicesAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
                Evidence(17, 22, 3),
                new byte[] { 1, 2, 3 },
                Evidence(17, 23, 3),
                new byte[] { 1, 2, 3 }));
    }

    /// <summary>Changed volume identifiers cannot be considered stable file identity.</summary>
    [Fact]
    public void DifferentOpenedFileVolumesAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
                Evidence(17, 22, 3),
                new byte[] { 1, 2, 3 },
                Evidence(18, 22, 3),
                new byte[] { 1, 2, 3 }));
    }

    /// <summary>Changed size or mismatch between metadata and bytes fails closed.</summary>
    [Fact]
    public void LengthChangesAndIncorrectMetadataAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
                Evidence(17, 22, 3),
                new byte[] { 1, 2, 3 },
                Evidence(17, 22, 2),
                new byte[] { 1, 2 }));
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
                Evidence(17, 22, 4),
                new byte[] { 1, 2, 3 },
                Evidence(17, 22, 4),
                new byte[] { 1, 2, 3 }));
    }

    /// <summary>A changed ACL assessment cannot be silently ignored.</summary>
    [Fact]
    public void AclAssessmentChangesFailClosed()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
                Evidence(17, 22, 3),
                new byte[] { 1, 2, 3 },
                new(17, 22, 1, 3, new(false, "ACL changed")),
                new byte[] { 1, 2, 3 }));
    }

    /// <summary>Unknown file identity and multiply-linked objects are rejected.</summary>
    [Fact]
    public void UnknownFileIndexAndMultipleLinksAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
                Evidence(17, 0, 3),
                new byte[] { 1, 2, 3 },
                Evidence(17, 0, 3),
                new byte[] { 1, 2, 3 }));
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
                new(17, 22, 2, 3, new(false, "copied only")),
                new byte[] { 1, 2, 3 },
                Evidence(17, 22, 3),
                new byte[] { 1, 2, 3 }));
    }

    /// <summary>Missing evidence cannot silently default to a permitted observation.</summary>
    [Fact]
    public void NullOpenedHandleEvidenceIsRejected()
    {
        Assert.Throws<ArgumentNullException>(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
                null!,
                new byte[] { 1, 2, 3 },
                Evidence(17, 22, 3),
                new byte[] { 1, 2, 3 }));
        Assert.Throws<ArgumentNullException>(() =>
            ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
                Evidence(17, 22, 3),
                new byte[] { 1, 2, 3 },
                null!,
                new byte[] { 1, 2, 3 }));
    }

    private static HandleFileEvidence Evidence(uint volume, ulong index, ulong length) =>
        new(volume, index, 1, length, new(false, "copied only"));
}
