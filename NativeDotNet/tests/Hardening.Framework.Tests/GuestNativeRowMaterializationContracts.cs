// <copyright file="GuestNativeRowMaterializationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Tests the actual WMI Guest-row mapping and native disposal using isolated fake records.</summary>
public sealed class GuestNativeRowMaterializationContracts
{
    private static readonly NativeRecord Guest = new(
        "S-1-5-21-1-2-3-501", "HOST", true, true);

    /// <summary>The real mapper emits the Guest account and releases all native resources.</summary>
    [Fact]
    public void ValidNativeGuestIsKnownAndDisposed()
    {
        using var query = new MemoryStream();
        using var collection = new MemoryStream();
        var guest = new NativeRecord(Guest.Sid, Guest.Domain, Guest.Local, Guest.Disabled);
        PolicyObservation observed = Evaluate([guest], query, collection);
        Assert.True(observed.Known);
        Assert.Equal("0", observed.Display);
        Assert.Equal(1, guest.ReleaseCount);
        Assert.False(query.CanRead);
        Assert.False(collection.CanRead);
    }

    /// <summary>Null native rows cannot hide behind otherwise valid Guest evidence.</summary>
    [Fact]
    public void NullNativeRowFailsClosedAndDisposesPriorRow()
    {
        using var query = new MemoryStream();
        using var collection = new MemoryStream();
        var guest = new NativeRecord(Guest.Sid, Guest.Domain, Guest.Local, Guest.Disabled);
        PolicyObservation result = Evaluate([guest, null], query, collection);
        Assert.False(result.Known);
        Assert.Contains("invalid account query", result.Display, StringComparison.Ordinal);
        Assert.Equal(1, guest.ReleaseCount);
        Assert.False(query.CanRead);
        Assert.False(collection.CanRead);
    }

    /// <summary>Malformed WMI property types must not become a known Guest state.</summary>
    /// <param name="field">Malformed native field identity.</param>
    [Theory]
    [InlineData("SID")]
    [InlineData("Domain")]
    [InlineData("LocalAccount")]
    [InlineData("Disabled")]
    public void WrongNativeFieldTypeFailsClosed(string field)
    {
        var bad = new NativeRecord(
            string.Equals(field, "SID", StringComparison.Ordinal) ? 501 : Guest.Sid,
            string.Equals(field, "Domain", StringComparison.Ordinal) ? 2 : Guest.Domain,
            string.Equals(field, "LocalAccount", StringComparison.Ordinal) ? "true" : Guest.Local,
            string.Equals(field, "Disabled", StringComparison.Ordinal) ? "false" : Guest.Disabled);
        using var query = new MemoryStream();
        using var collection = new MemoryStream();
        PolicyObservation result = Evaluate([bad], query, collection);
        Assert.False(result.Known);
        Assert.Contains("invalid account query", result.Display, StringComparison.Ordinal);
        Assert.Equal(1, bad.ReleaseCount);
        Assert.False(query.CanRead);
        Assert.False(collection.CanRead);
    }

    /// <summary>Empty native query results cannot become a known Guest state.</summary>
    [Fact]
    public void EmptyNativeRowSetIsUnknownAndDisposed()
    {
        using var query = new MemoryStream();
        using var collection = new MemoryStream();
        PolicyObservation observed = Evaluate(Array.Empty<object?>(), query, collection);
        Assert.False(observed.Known);
        Assert.Contains("absent", observed.Display, StringComparison.Ordinal);
        Assert.False(query.CanRead);
        Assert.False(collection.CanRead);
    }

    /// <summary>Native mapping retains the 4096-record limit and releases resources on early termination.</summary>
    [Fact]
    public void NativeMappedRowsEnforceLimitAndDispose()
    {
        using var query = new MemoryStream();
        using var collection = new MemoryStream();
        var guest = new NativeRecord(Guest.Sid, Guest.Domain, Guest.Local, Guest.Disabled);
        int generated = 0;
        IEnumerable<object?> Records()
        {
            yield return guest;
            for (int index = 0; index < 10000; index++)
            {
                generated++;
                yield return new NativeRecord("ignored", "OTHER", false, true);
            }
        }

        PolicyObservation observed = Evaluate(Records(), query, collection);
        Assert.False(observed.Known);
        Assert.Contains("limit", observed.Display, StringComparison.Ordinal);
        Assert.Equal(4096, generated);
        Assert.Equal(1, guest.ReleaseCount);
        Assert.False(query.CanRead);
        Assert.False(collection.CanRead);
    }

    /// <summary>A WMI property access fault cannot leak a partial Guest state.</summary>
    [Fact]
    public void NativePropertyReadFailureIsUnknownAndDisposed()
    {
        using var query = new MemoryStream();
        using var collection = new MemoryStream();
        var guest = new NativeRecord(Guest.Sid, Guest.Domain, Guest.Local, Guest.Disabled);
        IEnumerable<AccountObservation?> source = GuestAccountReader.ReadNativeRowSet(
            () => (query, collection, new object?[] { guest }),
            static (_, _) => throw new UnauthorizedAccessException("Synthetic WMI access denied."),
            static row => ((NativeRecord)row).ReleaseCount++);
        PolicyObservation result = GuestAccountReader.ReadFromProvider(() => source, "HOST");
        Assert.False(result.Known);
        Assert.Contains("unavailable", result.Display, StringComparison.Ordinal);
        Assert.Equal(1, guest.ReleaseCount);
        Assert.False(query.CanRead);
        Assert.False(collection.CanRead);
    }

    /// <summary>A WMI row-release failure makes the observation unavailable.</summary>
    [Fact]
    public void NativeRowDisposalFailureIsUnknown()
    {
        using var query = new MemoryStream();
        using var collection = new MemoryStream();
        var guest = new NativeRecord(Guest.Sid, Guest.Domain, Guest.Local, Guest.Disabled);
        IEnumerable<AccountObservation?> source = GuestAccountReader.ReadNativeRowSet(
            () => (query, collection, new object?[] { guest }),
            ReadProperty,
            static _ => throw new IOException("Synthetic WMI row disposal failed."));
        PolicyObservation result = GuestAccountReader.ReadFromProvider(() => source, "HOST");
        Assert.False(result.Known);
        Assert.Contains("unavailable", result.Display, StringComparison.Ordinal);
        Assert.False(query.CanRead);
        Assert.False(collection.CanRead);
    }

    /// <summary>The native query factory is deferred and its faults remain nonauthorizing.</summary>
    [Fact]
    public void NativeQueryOpenFailureIsUnknown()
    {
        IEnumerable<AccountObservation?> source = GuestAccountReader.ReadNativeRowSet(
            () => throw new UnauthorizedAccessException("Synthetic WMI query refused."),
            ReadProperty,
            static _ => { });
        PolicyObservation result = GuestAccountReader.ReadFromProvider(() => source, "HOST");
        Assert.False(result.Known);
        Assert.Contains("unavailable", result.Display, StringComparison.Ordinal);
    }

    /// <summary>The caller rejects an invalid host identity before opening any native query.</summary>
    [Fact]
    public void InvalidMachineIdentityNeverOpensQuery()
    {
        int opened = 0;
        IEnumerable<AccountObservation?> source = GuestAccountReader.ReadNativeRowSet(
            () =>
            {
                opened++;
                return (new MemoryStream(), new MemoryStream(), new object?[] { Guest });
            },
            ReadProperty,
            static _ => { });
        PolicyObservation result = GuestAccountReader.ReadFromProvider(() => source, string.Empty);
        Assert.False(result.Known);
        Assert.Equal(0, opened);
    }

    /// <summary>A foreign-machine account must be released without certifying the local Guest.</summary>
    [Fact]
    public void ForeignNativeRecordIsReleasedAndUnknown()
    {
        using var query = new MemoryStream();
        using var collection = new MemoryStream();
        var foreign = new NativeRecord("ignored", "OTHER", false, true);
        PolicyObservation result = Evaluate([foreign], query, collection);
        Assert.False(result.Known);
        Assert.Equal(1, foreign.ReleaseCount);
        Assert.False(query.CanRead);
        Assert.False(collection.CanRead);
    }

    /// <summary>A failed native WMI collection acquisition always releases the searcher handle.</summary>
    [Fact]
    public void QueryCollectionFailureReleasesQueryAndStaysUnknown()
    {
        using var query = new MemoryStream();
        IEnumerable<AccountObservation?> source = GuestAccountReader.ReadNativeRowSet(
            () => GuestAccountReader.AcquireNativeRowSet(
                () => query,
                static _ => throw new UnauthorizedAccessException("Synthetic WMI Get denied."),
                static _ => Array.Empty<object?>()),
            ReadProperty,
            static _ => { });
        PolicyObservation result = GuestAccountReader.ReadFromProvider(() => source, "HOST");
        Assert.False(result.Known);
        Assert.Contains("unavailable", result.Display, StringComparison.Ordinal);
        Assert.False(query.CanRead);
    }

    /// <summary>A faulty native record projection releases both the acquired result and searcher.</summary>
    [Fact]
    public void NativeProjectionFailureReleasesBothHandlesAndStaysUnknown()
    {
        using var query = new MemoryStream();
        using var collection = new MemoryStream();
        IEnumerable<AccountObservation?> source = GuestAccountReader.ReadNativeRowSet(
            () => GuestAccountReader.AcquireNativeRowSet(
                () => query,
                _ => collection,
                static _ => throw new IOException("Synthetic WMI native projection failed.")),
            ReadProperty,
            static _ => { });
        PolicyObservation result = GuestAccountReader.ReadFromProvider(() => source, "HOST");
        Assert.False(result.Known);
        Assert.Contains("unavailable", result.Display, StringComparison.Ordinal);
        Assert.False(query.CanRead);
        Assert.False(collection.CanRead);
    }

    /// <summary>Successful native acquisition transfers ownership until record enumeration completes.</summary>
    [Fact]
    public void NativeAcquisitionSucceedsAndDisposesAfterEnumeration()
    {
        using var query = new MemoryStream();
        using var collection = new MemoryStream();
        var guest = new NativeRecord(Guest.Sid, Guest.Domain, Guest.Local, Guest.Disabled);
        IEnumerable<AccountObservation?> source = GuestAccountReader.ReadNativeRowSet(
            () => GuestAccountReader.AcquireNativeRowSet(
                () => query,
                _ => collection,
                _ => new object?[] { guest }),
            ReadProperty,
            static row => ((NativeRecord)row).ReleaseCount++);
        PolicyObservation result = GuestAccountReader.ReadFromProvider(() => source, "HOST");
        Assert.True(result.Known);
        Assert.Equal("0", result.Display);
        Assert.Equal(1, guest.ReleaseCount);
        Assert.False(query.CanRead);
        Assert.False(collection.CanRead);
    }

    private static PolicyObservation Evaluate(
        IEnumerable<object?> rows,
        MemoryStream query,
        MemoryStream collection)
    {
        IEnumerable<AccountObservation?> source = GuestAccountReader.ReadNativeRowSet(
            () => (query, collection, rows),
            ReadProperty,
            static row => ((NativeRecord)row).ReleaseCount++);
        return GuestAccountReader.ReadFromProvider(() => source, "HOST");
    }

    private static object? ReadProperty(object row, string key)
    {
        var native = (NativeRecord)row;
        return key switch
        {
            "SID" => native.Sid,
            "Domain" => native.Domain,
            "LocalAccount" => native.Local,
            "Disabled" => native.Disabled,
            _ => throw new ArgumentOutOfRangeException(nameof(key)),
        };
    }

    private sealed record NativeRecord(object? Sid, object? Domain, object? Local, object? Disabled)
    {
        public int ReleaseCount { get; set; }
    }
}
