// <copyright file="ManagedResetAdversarialScopeContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Rejects dishonest or oversized read-only sets before producing any reset preview.</summary>
public sealed class ManagedResetAdversarialScopeContracts
{
    /// <summary>Neither a claimed managed nor selected count may disagree with enumerated identities.</summary>
    /// <param name="selectedScope">Whether the untrusted set supplies the selected subset.</param>
    /// <param name="claimed">The adversarial reported count.</param>
    /// <param name="yielded">The actual number of enumerated control IDs.</param>
    [Theory]
    [InlineData(false, 1, 2)]
    [InlineData(false, 2, 1)]
    [InlineData(true, 1, 2)]
    [InlineData(true, 2, 1)]
    public void CountMustMatchEnumeratedScope(bool selectedScope, int claimed, int yielded)
    {
        var catalog = Catalog.LoadEmbedded();
        string[] identities = catalog.Take(yielded).Select(row => row.Id).ToArray();
        var forged = new DishonestSet(identities, claimed);
        if (selectedScope)
        {
            var managed = identities.ToHashSet(StringComparer.Ordinal);
            Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManagedSelection(catalog, managed, forged));
        }
        else
        {
            Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, forged));
        }
    }

    /// <summary>A collection violating set semantics cannot bypass duplicate or bounded-enumeration checks.</summary>
    /// <param name="selectedScope">Whether the invalid collection supplies selected identities.</param>
    /// <param name="oversized">Whether to test an overlong enumerator instead of a duplicate pair.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void DuplicateOrOversizedEnumeratedScopeIsRejected(bool selectedScope, bool oversized)
    {
        var catalog = Catalog.LoadEmbedded();
        string[] identities = Enumerable.Repeat(catalog[0].Id, oversized ? 343 : 2).ToArray();
        var forged = new DishonestSet(identities, identities.Length);
        if (selectedScope)
        {
            var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
            Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManagedSelection(catalog, managed, forged));
        }
        else
        {
            Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, forged));
        }
    }

    /// <summary>Oversized or negative set counts must fail before a hostile enumerator is touched.</summary>
    /// <param name="selectedScope">Whether the selected subset rather than managed identities is dishonest.</param>
    /// <param name="claimed">The impossible source count reported by the caller.</param>
    [Theory]
    [InlineData(false, 1_000_000)]
    [InlineData(true, 1_000_000)]
    [InlineData(false, -1)]
    [InlineData(true, -1)]
    public void InvalidDeclaredScopeIsRejectedBeforeEnumeration(bool selectedScope, int claimed)
    {
        var catalog = Catalog.LoadEmbedded();
        var dishonest = new DishonestSet([catalog[0].Id], claimed);
        if (selectedScope)
        {
            var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
            Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManagedSelection(catalog, managed, dishonest));
        }
        else
        {
            Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, dishonest));
        }

        Assert.Equal(0, dishonest.Visited);
    }

    /// <summary>Hostile collection callbacks fail closed with one stable admission error.</summary>
    /// <param name="selectedScope">Whether selected or managed scope is hostile.</param>
    /// <param name="faultPoint">Zero for Count, one for enumeration, two for the final Count check.</param>
    /// <param name="faultKind">The untrusted collection exception class.</param>
    [Theory]
    [InlineData(false, 0, 0)]
    [InlineData(false, 0, 1)]
    [InlineData(false, 0, 2)]
    [InlineData(false, 1, 0)]
    [InlineData(false, 1, 1)]
    [InlineData(false, 1, 2)]
    [InlineData(false, 2, 0)]
    [InlineData(false, 2, 1)]
    [InlineData(false, 2, 2)]
    [InlineData(true, 0, 0)]
    [InlineData(true, 0, 1)]
    [InlineData(true, 0, 2)]
    [InlineData(true, 1, 0)]
    [InlineData(true, 1, 1)]
    [InlineData(true, 1, 2)]
    [InlineData(true, 2, 0)]
    [InlineData(true, 2, 1)]
    [InlineData(true, 2, 2)]
    public void CollectionCallbackFailureIsRejectedWithoutPartialResetScope(bool selectedScope, int faultPoint, int faultKind)
    {
        var catalog = Catalog.LoadEmbedded();
        var hostile = new DishonestSet([catalog[0].Id], 1, faultPoint, faultKind);
        InvalidDataException failure;
        if (selectedScope)
        {
            var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
            failure = Assert.Throws<InvalidDataException>(() =>
                DefaultResetMapping.ForManagedSelection(catalog, managed, hostile));
            Assert.Equal("Selected reset scope includes an unknown or unmanaged policy identity.", failure.Message);
        }
        else
        {
            failure = Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, hostile));
            Assert.Equal("Reset scope includes a noncanonical managed policy identity.", failure.Message);
        }

        Assert.Equal(faultPoint == 2 ? 1 : 0, hostile.Visited);
        switch (faultKind)
        {
            case 0:
                Assert.IsType<ArgumentException>(failure.InnerException);
                break;
            case 1:
                Assert.IsType<InvalidOperationException>(failure.InnerException);
                break;
            default:
                Assert.IsType<NotSupportedException>(failure.InnerException);
                break;
        }
    }

    private sealed class DishonestSet(string[] enumerated, int reportedCount, int faultPoint = -1, int faultKind = 0) : IReadOnlySet<string>
    {
        private readonly HashSet<string> values = new(enumerated, StringComparer.Ordinal);

        public int Count
        {
            get
            {
                if (faultPoint == 0 || (faultPoint == 2 && this.Visited > 0))
                {
                    throw CreateFault(faultKind, faultPoint);
                }

                return reportedCount;
            }
        }

        public int Visited { get; private set; }

        public bool Contains(string item) => this.values.Contains(item);

        public bool IsProperSubsetOf(IEnumerable<string> other) => this.values.IsProperSubsetOf(other);

        public bool IsProperSupersetOf(IEnumerable<string> other) => this.values.IsProperSupersetOf(other);

        public bool IsSubsetOf(IEnumerable<string> other) => this.values.IsSubsetOf(other);

        public bool IsSupersetOf(IEnumerable<string> other) => this.values.IsSupersetOf(other);

        public bool Overlaps(IEnumerable<string> other) => this.values.Overlaps(other);

        public bool SetEquals(IEnumerable<string> other) => this.values.SetEquals(other);

        public IEnumerator<string> GetEnumerator()
        {
            if (faultPoint == 1)
            {
                throw CreateFault(faultKind, faultPoint);
            }

            foreach (string id in enumerated)
            {
                this.Visited++;
                yield return id;
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();

        private static Exception CreateFault(int kind, int point)
        {
            string message = $"Untrusted collection callback failed at phase {point}.";
            return kind switch
            {
                0 => new ArgumentException(message, nameof(kind)),
                1 => new InvalidOperationException(message),
                _ => new NotSupportedException(message),
            };
        }
    }
}
