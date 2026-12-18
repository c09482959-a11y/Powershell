// <copyright file="ManagedIdJournalDishonestCountContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Hardening.Domain;
using Hardening.Persistence;
using Xunit;

/// <summary>Malicious collection metadata cannot hide an excessive enumerated policy scope.</summary>
public sealed class ManagedIdJournalDishonestCountContracts
{
    /// <summary>Managed IDs beyond the 342-entry catalog fail even if Count falsely reports one.</summary>
    [Fact]
    public void DishonestManagedCountCannotHideOversizedSnapshot()
    {
        string[] ids = Catalog.LoadEmbedded().Select(x => x.Id).ToArray();
        Assert.Equal(342, ids.Length);
        IReadOnlyList<string> malicious = new DishonestCountList(ids.Append(ids[0]).ToArray());
        Assert.True(malicious.Count == 1);
        var proposed = new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", malicious, Array.Empty<string>());
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(proposed));
        Assert.Equal("Managed-ID journal identity count exceeds the catalog.", error.Message);
    }

    /// <summary>Requested IDs beyond the catalog cannot escape validation by lying about Count.</summary>
    [Fact]
    public void DishonestRequestedCountCannotHideOversizedSnapshot()
    {
        string[] ids = Catalog.LoadEmbedded().Select(x => x.Id).ToArray();
        IReadOnlyList<string> malicious = new DishonestCountList(ids.Append(ids[0]).ToArray());
        Assert.True(malicious.Count == 1);
        var proposed = new ManagedIdJournal(Guid.NewGuid(), 1, "Prepared", ids, malicious);
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(proposed));
        Assert.Equal("Managed-ID journal identity count exceeds the catalog.", error.Message);
    }

    private sealed class DishonestCountList(string[] actual) : IReadOnlyList<string>
    {
        public int Count => 1;

        public string this[int index] => actual[index];

        public IEnumerator<string> GetEnumerator() => ((IEnumerable<string>)actual).GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
