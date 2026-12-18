// <copyright file="ManagedIdJournalCapacityContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Persistence;
using Xunit;

/// <summary>Mutation-focused bounds and phase contracts for the untrusted native journal.</summary>
public sealed class ManagedIdJournalCapacityContracts
{
    /// <summary>Neither identity array may be absent, even before a local snapshot is created.</summary>
    /// <param name="missingManaged">Which array is missing.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void MissingIdentityArraysReportTheOffendingParameter(bool missingManaged)
    {
        var state = Idle();
        var broken = missingManaged
            ? state with { ManagedIds = null! }
            : state with { RequestedIds = null! };
        var error = Assert.Throws<ArgumentNullException>(() => ManagedIdJournalCodec.Encode(broken));
        Assert.Equal(missingManaged ? "ManagedIds" : "RequestedIds", error.ParamName);
    }

    /// <summary>Managed scope cannot exceed the complete immutable 342-policy catalog.</summary>
    [Fact]
    public void OversizedManagedSetIsRejectedBeforeSerialization()
    {
        var entries = Catalog.LoadEmbedded().Select(row => row.Id).ToArray();
        Assert.Equal(342, entries.Length);
        var ids = entries.Append(entries[0]).ToArray();
        var state = Idle() with { ManagedIds = ids };
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Managed-ID journal identity count exceeds the catalog.", error.Message);
    }

    /// <summary>Requested scope has an independent bound even if its managed scope is valid.</summary>
    [Fact]
    public void OversizedRequestedSetIsRejectedBeforeSerialization()
    {
        var entries = Catalog.LoadEmbedded().Select(row => row.Id).ToArray();
        var ids = entries.Append(entries[0]).ToArray();
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Prepared", entries, ids);
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Managed-ID journal identity count exceeds the catalog.", error.Message);
    }

    /// <summary>All 342 original identities may be managed and selected without enabling execution.</summary>
    [Fact]
    public void ExactlyFullManagedAndRequestedCatalogIsStructurallyValid()
    {
        var ids = Catalog.LoadEmbedded().Select(row => row.Id).ToArray();
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Prepared", ids, ids);
        var result = ManagedIdJournalCodec.Decode(ManagedIdJournalCodec.Encode(state));
        Assert.Equal(342, result.ManagedIds.Count);
        Assert.Equal(342, result.RequestedIds.Count);
        Assert.Equal(ids, result.RequestedIds);
    }

    /// <summary>An idle journal cannot carry a pending request even when it is managed.</summary>
    [Fact]
    public void IdlePhaseNeverRetainsRequestedWork()
    {
        string id = Catalog.LoadEmbedded()[0].Id;
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", new[] { id }, new[] { id });
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Managed-ID journal request exceeds its managed scope.", error.Message);
    }

    /// <summary>Prepared and interrupted transactions must each retain a nonempty work scope.</summary>
    /// <param name="phase">The non-idle phase to check.</param>
    [Theory]
    [InlineData("Prepared")]
    [InlineData("Incomplete")]
    public void ActivePhasesRequireAnExplicitRequestedScope(string phase)
    {
        string id = Catalog.LoadEmbedded()[0].Id;
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, phase, new[] { id }, Array.Empty<string>());
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Managed-ID journal request exceeds its managed scope.", error.Message);
    }

    /// <summary>Prepared and interrupted records retain exact canonical membership and request order.</summary>
    /// <param name="phase">The phase to round-trip.</param>
    [Theory]
    [InlineData("Prepared")]
    [InlineData("Incomplete")]
    public void ActivePhasesRoundTripWithOneRequestedManagedPolicy(string phase)
    {
        string id = Catalog.LoadEmbedded()[0].Id;
        var state = new ManagedIdJournal(Guid.NewGuid(), 9, phase, new[] { id }, new[] { id });
        var result = ManagedIdJournalCodec.Decode(ManagedIdJournalCodec.Encode(state));
        Assert.Equal(phase, result.Phase);
        Assert.Equal(new[] { id }, result.RequestedIds);
    }

    /// <summary>Committed state can contain an empty request without implying a new mutation.</summary>
    [Fact]
    public void CommittedWithNoRequestedIdsIsStructurallyValid()
    {
        var state = Idle() with { Phase = "Committed" };
        var result = ManagedIdJournalCodec.Decode(ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Committed", result.Phase);
        Assert.Empty(result.RequestedIds);
    }

    /// <summary>A requested subset must also preserve canonical ordering and uniqueness.</summary>
    [Fact]
    public void DuplicateRequestedIdsCannotBeHiddenByValidManagedSet()
    {
        var ids = Catalog.LoadEmbedded().Take(2).Select(x => x.Id).ToArray();
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Prepared", ids, new[] { ids[0], ids[0] });
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Managed-ID journal identities must be unique canonical ordered IDs.", error.Message);
    }

    /// <summary>A reversed request order cannot become a new canonical mutation scope.</summary>
    [Fact]
    public void ReorderedRequestedIdsAreRejected()
    {
        var ids = Catalog.LoadEmbedded().Take(2).Select(x => x.Id).ToArray();
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Prepared", ids, ids.Reverse().ToArray());
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Managed-ID journal identities must be unique canonical ordered IDs.", error.Message);
    }

    private static ManagedIdJournal Idle()
        => new(Guid.NewGuid(), 1, "Idle", Array.Empty<string>(), Array.Empty<string>());
}
