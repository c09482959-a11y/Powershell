// <copyright file="ReadOnlyOpenedHandleContinuityContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Pure synthetic snapshots; no live user-profile settings are inspected or written.</summary>
public sealed class ReadOnlyOpenedHandleContinuityContracts
{
    /// <summary>Verifies two identical observations pass only as read only preflight.</summary>
    [Fact]
    public void TwoIdenticalObservationsPassOnlyAsReadOnlyPreflight()
    {
        AclAssessment result = ReadOnlyOpenedFileIdentity.CompareObservations(Good(), Good());
        Assert.True(result.Accepted);
        Assert.Contains("not storage authorization", result.Reason, StringComparison.Ordinal);
    }

    /// <summary>Verifies replacement at same path is rejected.</summary>
    [Fact]
    public void ReplacementAtSamePathIsRejected()
    {
        Assert.False(ReadOnlyOpenedFileIdentity.CompareObservations(Good(), Good(fileIndex: 8)).Accepted);
    }

    /// <summary>Verifies different volume at same path is rejected.</summary>
    [Fact]
    public void DifferentVolumeAtSamePathIsRejected()
    {
        Assert.False(ReadOnlyOpenedFileIdentity.CompareObservations(Good(), Good(volume: 101)).Accepted);
    }

    /// <summary>Verifies even the same file identity at a different path is rejected.</summary>
    [Fact]
    public void EvenTheSameFileIdentityAtADifferentPathIsRejected()
    {
        Assert.False(ReadOnlyOpenedFileIdentity.CompareObservations(
            Good(), Good(path: @"C:\Synthetic\retained.json")).Accepted);
    }

    /// <summary>Verifies failed or missing identity is rejected.</summary>
    [Fact]
    public void FailedOrMissingIdentityIsRejected()
    {
        Assert.False(ReadOnlyOpenedFileIdentity.CompareObservations(
            new(false, "Cannot inspect", null), Good()).Accepted);
        Assert.False(ReadOnlyOpenedFileIdentity.CompareObservations(
            Good(), new(true, "Missing", null)).Accepted);
    }

    /// <summary>Verifies null snapshots fail closed.</summary>
    [Fact]
    public void NullSnapshotsFailClosed()
    {
        Assert.Throws<ArgumentNullException>(() =>
            ReadOnlyOpenedFileIdentity.CompareObservations(null!, Good()));
        Assert.Throws<ArgumentNullException>(() =>
            ReadOnlyOpenedFileIdentity.CompareObservations(Good(), null!));
    }

    private static OpenedFileInspection Good(
        uint volume = 100,
        ulong fileIndex = 7,
        string path = @"C:\Synthetic\preferences.json") =>
        new(true, "Read-only fixture", new OpenedFileIdentity(volume, fileIndex, path));
}
