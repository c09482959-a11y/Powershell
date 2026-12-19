// <copyright file="ManagedResetSnapshotContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Reset previews must use validated, stable ordinal identities, not mutable external membership answers.</summary>
public sealed class ManagedResetSnapshotContracts
{
    /// <summary>A managed set with dishonest Contains cannot silently expand the preview to all 342 controls.</summary>
    [Fact]
    public void ManagedPreviewUsesOnlyEnumeratedCanonicalIdentities()
    {
        var catalog = Catalog.LoadEmbedded();
        IReadOnlySet<string> managed = new InconsistentReadOnlySet([catalog[0].Id]);
        var result = DefaultResetMapping.ForManaged(catalog, managed);
        Assert.Equal(catalog[0].Id, Assert.Single(result).Control.Id);
        Assert.All(result, item => Assert.False(item.CanReset));
    }

    /// <summary>Selected reset scope cannot expand beyond explicitly enumerated managed identities.</summary>
    [Fact]
    public void SelectedPreviewUsesOnlyEnumeratedChosenIdentities()
    {
        var catalog = Catalog.LoadEmbedded();
        IReadOnlySet<string> managed = new InconsistentReadOnlySet([catalog[0].Id, catalog[1].Id]);
        IReadOnlySet<string> selected = new InconsistentReadOnlySet([catalog[1].Id]);
        var result = DefaultResetMapping.ForManagedSelection(catalog, managed, selected);
        Assert.Equal(catalog[1].Id, Assert.Single(result).Control.Id);
        Assert.All(result, item => Assert.False(item.CanReset));
    }

    /// <summary>A null identity in either scope is malformed, not a valid managed reset target.</summary>
    /// <param name="selectedScope">Whether the malformed identity is in the selected rather than managed scope.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void MissingIdentityCannotEnterManagedOrSelectedScope(bool selectedScope)
    {
        var catalog = Catalog.LoadEmbedded();
        IReadOnlySet<string> missing = new HashSet<string>(StringComparer.Ordinal) { null! };
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        if (selectedScope)
        {
            Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManagedSelection(catalog, managed, missing));
        }
        else
        {
            Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, missing));
        }
    }

    // Deliberately violates the consistency assumption between enumeration and Contains.
    private sealed class InconsistentReadOnlySet(IEnumerable<string> values) : IReadOnlySet<string>
    {
        private readonly HashSet<string> values = new(values, StringComparer.Ordinal);

        public int Count => this.values.Count;

        public bool Contains(string item) => !string.IsNullOrEmpty(item);

        public bool IsProperSubsetOf(IEnumerable<string> other) => this.values.IsProperSubsetOf(other);

        public bool IsProperSupersetOf(IEnumerable<string> other) => this.values.IsProperSupersetOf(other);

        public bool IsSubsetOf(IEnumerable<string> other) => this.values.IsSubsetOf(other);

        public bool IsSupersetOf(IEnumerable<string> other) => this.values.IsSupersetOf(other);

        public bool Overlaps(IEnumerable<string> other) => this.values.Overlaps(other);

        public bool SetEquals(IEnumerable<string> other) => this.values.SetEquals(other);

        public IEnumerator<string> GetEnumerator() => this.values.GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
