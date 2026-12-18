// <copyright file="ManagedIdJournalMutatingCollectionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using System.Text;
using Hardening.Domain;
using Hardening.Persistence;
using Xunit;

/// <summary>Adversarial in-memory collection cannot change a journal's IDs after validation.</summary>
public sealed class ManagedIdJournalMutatingCollectionContracts
{
    /// <summary>A caller collection changing between enumeration passes cannot bypass canonical validation.</summary>
    [Fact]
    public void EncodeUsesTheSameCanonicalIdentitySnapshotForValidationAndSerialization()
    {
        string original = Catalog.LoadEmbedded()[0].Id;
        IReadOnlyList<string> changing = new PassDependentIdentityList(original, "X999");
        var journal = new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", changing, Array.Empty<string>());
        byte[] serialized = ManagedIdJournalCodec.Encode(journal);
        string encoded = Encoding.UTF8.GetString(serialized);
        Assert.DoesNotContain("X999", encoded, StringComparison.Ordinal);
        Assert.Equal(new[] { original }, ManagedIdJournalCodec.Decode(serialized).ManagedIds);
    }

    private sealed class PassDependentIdentityList(string firstIdentity, string secondIdentity)
        : IReadOnlyList<string>
    {
        private int passes;

        public int Count => 1;

        public string this[int index] => index == 0 ? firstIdentity : throw new ArgumentOutOfRangeException(nameof(index));

        public IEnumerator<string> GetEnumerator()
        {
            int pass = Interlocked.Increment(ref this.passes);
            yield return pass == 1 ? firstIdentity : secondIdentity;
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
