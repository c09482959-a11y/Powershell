// <copyright file="ManagedIdJournalCodecContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Hardening.Domain;
using Hardening.Persistence;
using Xunit;

/// <summary>Typed minimal journal behavior before protected storage or privileged writes exist.</summary>
public sealed class ManagedIdJournalCodecContracts
{
    /// <summary>Round-trip preserves policy identities and never stores historical policy values.</summary>
    [Fact]
    public void RoundTripContainsOnlyManagedScopeAndNoOriginalValues()
    {
        var catalog = Catalog.LoadEmbedded();
        var state = new ManagedIdJournal(
            Guid.NewGuid(),
            7,
            "Prepared",
            new[] { catalog[0].Id, catalog[2].Id },
            new[] { catalog[2].Id });
        byte[] bytes = ManagedIdJournalCodec.Encode(state);
        var decoded = ManagedIdJournalCodec.Decode(bytes);
        Assert.Equal(state.OperationId, decoded.OperationId);
        Assert.Equal(state.Sequence, decoded.Sequence);
        Assert.Equal(state.ManagedIds, decoded.ManagedIds);
        Assert.Equal(state.RequestedIds, decoded.RequestedIds);
        Assert.DoesNotContain("BeforeDigest", Encoding.UTF8.GetString(bytes), StringComparison.Ordinal);
        Assert.DoesNotContain("OriginalValue", Encoding.UTF8.GetString(bytes), StringComparison.Ordinal);
        var scoped = DefaultResetMapping.ForManaged(
            catalog, new HashSet<string>(decoded.ManagedIds, StringComparer.Ordinal));
        Assert.Equal(2, scoped.Count);
        Assert.All(scoped, item => Assert.False(item.CanReset));
    }

    /// <summary>A ready record can have an empty managed set and cannot request a policy change.</summary>
    [Fact]
    public void IdleEmptyStateIsWellFormedButUnauthorizing()
    {
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", Array.Empty<string>(), Array.Empty<string>());
        var decoded = ManagedIdJournalCodec.Decode(ManagedIdJournalCodec.Encode(state));
        Assert.Empty(decoded.ManagedIds);
        Assert.Empty(decoded.RequestedIds);
    }

    /// <summary>Forged requests for policies outside the protected managed list cannot be encoded.</summary>
    [Fact]
    public void UnmanagedRequestedIdentityIsRejected()
    {
        var catalog = Catalog.LoadEmbedded();
        var value = new ManagedIdJournal(Guid.NewGuid(), 1, "Prepared", new[] { catalog[0].Id }, new[] { catalog[1].Id });
        Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(value));
    }

    /// <summary>Unknown and reordered identities cannot acquire implicit canonical membership.</summary>
    [Fact]
    public void UnsortedAndDuplicateManagedIdentitySetsAreRejected()
    {
        var catalog = Catalog.LoadEmbedded();
        foreach (string[] ids in new[]
        {
            new[] { catalog[1].Id, catalog[0].Id },
            new[] { catalog[0].Id, catalog[0].Id },
            new[] { "X999" },
        })
        {
            var record = new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", ids, Array.Empty<string>());
            Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(record));
        }
    }

    /// <summary>Invalid record lengths and non-JSON content fail closed.</summary>
    [Fact]
    public void OversizedOrMalformedStateCannotBeDecoded()
    {
        Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(new byte[32_769]));
        Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode("not JSON"u8.ToArray()));
    }

    /// <summary>Duplicate fields and extra fields cannot silently change the chosen schema.</summary>
    [Fact]
    public void DuplicateOrUnknownPropertiesAreRejected()
    {
        var bytes = ManagedIdJournalCodec.Encode(new ManagedIdJournal(
            Guid.NewGuid(), 1, "Idle", Array.Empty<string>(), Array.Empty<string>()));
        string json = Encoding.UTF8.GetString(bytes);
        string extra = json[..^1] + ",\"Unexpected\":1}";
        string duplicate = json[..^1] + ",\"Sequence\":8}";
        Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(extra)));
        Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(duplicate)));
    }

    /// <summary>Schema drift and catalog substitutions never become trusted managed state.</summary>
    [Fact]
    public void WrongCatalogHashAndSchemaAreRejected()
    {
        byte[] bytes = ManagedIdJournalCodec.Encode(new ManagedIdJournal(
            Guid.NewGuid(), 1, "Idle", Array.Empty<string>(), Array.Empty<string>()));
        string json = Encoding.UTF8.GetString(bytes);
        var forged = json.Replace(Catalog.ExpectedHash, new string('0', 64), StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(json.Replace("\"Schema\":1", "\"Schema\":2", StringComparison.Ordinal))));
    }

    /// <summary>Invalid phases and replay-like zero sequences do not pass structural qualification.</summary>
    [Fact]
    public void InvalidStatusAndSequenceAreRejected()
    {
        foreach (ManagedIdJournal record in new[]
        {
            new ManagedIdJournal(Guid.NewGuid(), 0, "Idle", Array.Empty<string>(), Array.Empty<string>()),
            new ManagedIdJournal(Guid.Empty, 1, "Idle", Array.Empty<string>(), Array.Empty<string>()),
            new ManagedIdJournal(Guid.NewGuid(), 1, "Restored", Array.Empty<string>(), Array.Empty<string>()),
            new ManagedIdJournal(Guid.NewGuid(), 1, "Prepared", Array.Empty<string>(), Array.Empty<string>()),
        })
        {
            Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(record));
        }
    }
}
