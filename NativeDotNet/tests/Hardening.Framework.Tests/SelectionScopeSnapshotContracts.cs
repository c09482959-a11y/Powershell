// <copyright file="SelectionScopeSnapshotContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Preview and reconciliation must not trust inconsistent external set membership answers.</summary>
public sealed class SelectionScopeSnapshotContracts
{
    /// <summary>Preview includes only selected IDs enumerated and validated, not every control claimed by Contains.</summary>
    [Fact]
    public void ReadOnlyPreviewDoesNotExpandSelectionFromInconsistentSet()
    {
        var catalog = Catalog.LoadEmbedded();
        var selected = new InconsistentReadOnlySet(["R001"]);
        var observations = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal)
        {
            ["R001"] = ("Not scanned", false, string.Empty, false),
        };
        var report = SelectionPreview.Build(catalog, selected, 26100, observations);
        Assert.Equal("R001", Assert.Single(report.Items).Id);
        Assert.DoesNotContain(report.Warnings, warning => warning.Contains("PROHIBITED: IPv6", StringComparison.Ordinal));
    }

    /// <summary>Reconciliation must not expand selected or managed scope based on dishonest Contains.</summary>
    [Fact]
    public void ReadOnlyReconciliationUsesEnumeratedManagedAndSelectedIdentities()
    {
        var catalog = Catalog.LoadEmbedded();
        var selected = new InconsistentReadOnlySet(["R001"]);
        var managed = new InconsistentReadOnlySet(["R001"]);
        var result = SelectionReconciliation.Build(catalog, selected, managed, pending: false, build: 26100);
        var planned = Assert.Single(result.Controls);
        Assert.Equal("R001", planned.Id);
        Assert.Equal(PlannedDisposition.PreviouslyManagedSelected, planned.Disposition);
        Assert.DoesNotContain(result.Blockers, blocker => blocker.Contains("IPv6 custom-only", StringComparison.Ordinal));
    }

    // Enumeration yields the actual scope, while Contains falsely claims every catalog identity.
    private sealed class InconsistentReadOnlySet(IEnumerable<string> values) : IReadOnlySet<string>
    {
        private readonly HashSet<string> actual = new(values, StringComparer.Ordinal);

        public int Count => this.actual.Count;

        public bool Contains(string item) => !string.IsNullOrEmpty(item);

        public bool IsProperSubsetOf(IEnumerable<string> other) => this.actual.IsProperSubsetOf(other);

        public bool IsProperSupersetOf(IEnumerable<string> other) => this.actual.IsProperSupersetOf(other);

        public bool IsSubsetOf(IEnumerable<string> other) => this.actual.IsSubsetOf(other);

        public bool IsSupersetOf(IEnumerable<string> other) => this.actual.IsSupersetOf(other);

        public bool Overlaps(IEnumerable<string> other) => this.actual.Overlaps(other);

        public bool SetEquals(IEnumerable<string> other) => this.actual.SetEquals(other);

        public IEnumerator<string> GetEnumerator() => this.actual.GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
