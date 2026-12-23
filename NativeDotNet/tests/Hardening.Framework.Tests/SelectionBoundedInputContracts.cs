// <copyright file="SelectionBoundedInputContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Malformed read-only preview inputs cannot cause unbounded enumeration or inferred authority.</summary>
public sealed class SelectionBoundedInputContracts
{
    /// <summary>Neither preview entrypoint may enumerate past the first surplus catalog control.</summary>
    /// <param name="reconciliation">Which read-only entrypoint receives the catalog.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CatalogEnumerationStopsAtFirstSurplusRecord(bool reconciliation)
    {
        var original = Catalog.LoadEmbedded();
        var forged = new DishonestCatalog(original, original.Count, 400);
        Assert.Throws<InvalidDataException>(() => Inspect(reconciliation, forged, EmptyIds()));
        Assert.Equal(original.Count + 1, forged.Visited);
    }

    /// <summary>Large dishonest catalog counts must be rejected before enumeration begins.</summary>
    /// <param name="reconciliation">Which read-only entrypoint receives the catalog.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DeclaredOversizedCatalogIsRejectedWithoutEnumeration(bool reconciliation)
    {
        var original = Catalog.LoadEmbedded();
        var forged = new DishonestCatalog(original, 1_000_000, 400);
        Assert.Throws<InvalidDataException>(() => Inspect(reconciliation, forged, EmptyIds()));
        Assert.Equal(0, forged.Visited);
    }

    /// <summary>A truncated enumerator must not silently become a smaller valid catalog.</summary>
    /// <param name="reconciliation">Which read-only entrypoint receives the catalog.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PrematureEndCannotBeClassifiedAsValidCatalog(bool reconciliation)
    {
        var original = Catalog.LoadEmbedded();
        var forged = new DishonestCatalog(original, original.Count, original.Count - 1);
        Assert.Throws<InvalidDataException>(() => Inspect(reconciliation, forged, EmptyIds()));
        Assert.Equal(original.Count - 1, forged.Visited);
    }

    /// <summary>Forged set Count cannot hide a different selected or managed scope.</summary>
    /// <param name="reconciliation">Whether to call the reconciliation planner.</param>
    /// <param name="managed">Whether the dishonest set is supplied as managed identities.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void DeclaredOversizedSetIsRejectedBeforeReadingIds(bool reconciliation, bool managed)
    {
        var bogus = new DishonestSet(["R001"], 1_000_000);
        var catalog = Catalog.LoadEmbedded();
        if (managed)
        {
            Assert.Throws<InvalidDataException>(() => SelectionReconciliation.Build(catalog, EmptyIds(), bogus, false, 26300));
        }
        else
        {
            Assert.Throws<InvalidDataException>(() => Inspect(reconciliation, catalog, bogus));
        }

        Assert.Equal(0, bogus.Visited);
    }

    /// <summary>Read-only observed value collections cannot spoof their declared size.</summary>
    [Fact]
    public void OversizedObservationCountIsRejectedBeforeReadingValues()
    {
        var bogus = new DishonestObservations(1_000_000);
        Assert.Throws<InvalidDataException>(() => SelectionPreview.Build(Catalog.LoadEmbedded(), EmptyIds(), 26300, bogus));
        Assert.Equal(0, bogus.Visited);
    }

    /// <summary>Canonical empty inputs remain nonauthorizing and keep the mandatory broker blocker.</summary>
    [Fact]
    public void CanonicalPreviewAndReconciliationKeepTheirDenyOnlyContracts()
    {
        var catalog = Catalog.LoadEmbedded();
        var preview = SelectionPreview.Build(catalog, EmptyIds(), 26300, EmptyObservations());
        Assert.Empty(preview.Items);
        Assert.Contains(preview.Blockers, x => x.Contains("No mutation authorized.", StringComparison.Ordinal));
        var reconciliation = SelectionReconciliation.Build(catalog, EmptyIds(), EmptyIds(), false, 26300);
        Assert.Empty(reconciliation.Controls);
        Assert.Contains(reconciliation.Blockers, x => x.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>Unobserved controls must remain unknown or unsupported without inferring a live policy state.</summary>
    /// <param name="build">A declared supported or explicitly unsupported Windows build.</param>
    /// <param name="expectedStatus">The independent fail-closed display status.</param>
    [Theory]
    [InlineData(26300, "Unknown / unreadable")]
    [InlineData(0, "Unsupported build")]
    public void UnobservedPreviewRetainsFailClosedStatus(int build, string expectedStatus)
    {
        var catalog = Catalog.LoadEmbedded();
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        var preview = SelectionPreview.Build(catalog, selected, build, EmptyObservations());
        var item = Assert.Single(preview.Items);
        Assert.Equal("R001", item.Id);
        Assert.Equal("Not scanned", item.Current);
        Assert.Equal(expectedStatus, item.Status);
        Assert.Contains(preview.Blockers, reason => reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>Observed policy and live data must not be replaced by the unobserved status fallback.</summary>
    /// <param name="known">Whether the policy observation is independently readable.</param>
    /// <param name="expectedStatus">The independent read-only status contract.</param>
    [Theory]
    [InlineData(false, "Unknown / unreadable")]
    [InlineData(true, "Configuration matches; effect not verified")]
    public void ObservedPreviewRetainsKnownValueSemantics(bool known, string expectedStatus)
    {
        var catalog = Catalog.LoadEmbedded();
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        var observations = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(
            StringComparer.Ordinal)
        {
            ["R001"] = (Current: "DWORD:1", Known: known, Live: "DWORD:1", LiveKnown: true),
        };
        var preview = SelectionPreview.Build(catalog, selected, 26300, observations);
        var item = Assert.Single(preview.Items);
        Assert.Equal("DWORD:1", item.Current);
        Assert.Equal(expectedStatus, item.Status);
        Assert.Contains(preview.Blockers, reason => reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>Empty historical catalog inputs remain inspectable without any selection authority.</summary>
    [Fact]
    public void EmptyCatalogRemainsAReadOnlyNonAuthorizingPreview()
    {
        var preview = SelectionPreview.Build([], EmptyIds(), 26300, EmptyObservations());
        Assert.Empty(preview.Items);
        Assert.Contains(preview.Blockers, reason => reason.Contains("No mutation authorized.", StringComparison.Ordinal));
        var reconciled = SelectionReconciliation.Build([], EmptyIds(), EmptyIds(), false, 26300);
        Assert.Empty(reconciled.Controls);
        Assert.Contains(reconciled.Blockers, reason => reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>The final 342nd canonical ID remains within the declared scope boundary.</summary>
    [Fact]
    public void EntireOriginalSelectedPopulationDoesNotExceedBoundary()
    {
        var catalog = Catalog.LoadEmbedded();
        var selected = catalog.Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        var preview = SelectionPreview.Build(catalog, selected, 26300, EmptyObservations());
        Assert.Equal(catalog.Count, preview.Items.Count);
        Assert.Contains(preview.Blockers, reason => reason.Contains("No mutation authorized.", StringComparison.Ordinal));
        var reconciled = SelectionReconciliation.Build(catalog, selected, selected, false, 26300);
        Assert.Equal(catalog.Count, reconciled.Controls.Count);
        Assert.Contains(reconciled.Blockers, reason => reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>Exactly 342 distinct canonical observations are not an overlong input.</summary>
    [Fact]
    public void EntireOriginalObservationPopulationDoesNotExceedBoundary()
    {
        var catalog = Catalog.LoadEmbedded();
        var observations = catalog.ToDictionary(
            row => row.Id,
            _ => (Current: "Not scanned", Known: false, Live: string.Empty, LiveKnown: false),
            StringComparer.Ordinal);
        var preview = SelectionPreview.Build(catalog, EmptyIds(), 26300, observations);
        Assert.Empty(preview.Items);
        Assert.Contains(preview.Blockers, reason => reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>Changing a claimed count cannot make an extra selected ID disappear.</summary>
    /// <param name="reconciliation">Which read-only entrypoint receives the hostile set.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ActualSelectedEnumerationMustMatchReportedCount(bool reconciliation)
    {
        var liar = new DishonestSet(["R001", "R002"], reported: 1);
        Assert.Throws<InvalidDataException>(() => Inspect(reconciliation, Catalog.LoadEmbedded(), liar));
        Assert.Equal(2, liar.Visited);
    }

    /// <summary>Duplicate or empty IDs must stop enumeration immediately, not after later rows.</summary>
    /// <param name="invalid">The duplicate or empty policy identity.</param>
    [Theory]
    [InlineData("R001")]
    [InlineData("")]
    public void InvalidSelectedIdentityStopsBeforeReadingSubsequentRows(string invalid)
    {
        var liar = new DishonestSet(["R001", invalid, "R002"], reported: 3);
        Assert.Throws<InvalidDataException>(() => Inspect(false, Catalog.LoadEmbedded(), liar));
        Assert.Equal(2, liar.Visited);
    }

    /// <summary>An untrusted set may only be rejected after the first real 343rd control.</summary>
    [Fact]
    public void SurplusSelectionCannotPrematurelyRejectLastValidControl()
    {
        var catalog = Catalog.LoadEmbedded();
        var ids = catalog.Select(row => row.Id).Append(catalog[0].Id).ToArray();
        var liar = new DishonestSet(ids, reported: catalog.Count);
        Assert.Throws<InvalidDataException>(() => Inspect(false, catalog, liar));
        Assert.Equal(catalog.Count + 1, liar.Visited);
    }

    /// <summary>A dishonest map cannot report two observations but emit only one.</summary>
    [Fact]
    public void ObservationsMustRejectEnumeratorCountShortfall()
    {
        var liar = new HostileObservationMap(2, 2, [ObservedRow("R001")]);
        Assert.Throws<InvalidDataException>(() => SelectionPreview.Build(Catalog.LoadEmbedded(), EmptyIds(), 26300, liar));
        Assert.Equal(1, liar.Visited);
    }

    /// <summary>A changing map count is not accepted after an otherwise matching enumeration.</summary>
    [Fact]
    public void ObservationsMustRejectCountChangesAfterEnumeration()
    {
        var liar = new HostileObservationMap(1, 2, [ObservedRow("R001")]);
        Assert.Throws<InvalidDataException>(() => SelectionPreview.Build(Catalog.LoadEmbedded(), EmptyIds(), 26300, liar));
        Assert.Equal(1, liar.Visited);
    }

    /// <summary>Duplicate keys cannot silently collapse into a single observation.</summary>
    [Fact]
    public void DuplicateObservationIdentityMustBeRejectedOnSecondRecord()
    {
        var liar = new HostileObservationMap(2, 2, [ObservedRow("R001"), ObservedRow("R001")]);
        Assert.Throws<InvalidDataException>(() => SelectionPreview.Build(Catalog.LoadEmbedded(), EmptyIds(), 26300, liar));
        Assert.Equal(2, liar.Visited);
    }

    /// <summary>A null observation identity must fail as input corruption, not as a collection exception.</summary>
    [Fact]
    public void NullObservationIdentityUsesFailClosedAdmissionError()
    {
        var liar = new HostileObservationMap(1, 1, [ObservedRow(null!)]);
        Assert.Throws<InvalidDataException>(() => SelectionPreview.Build(Catalog.LoadEmbedded(), EmptyIds(), 26300, liar));
        Assert.Equal(1, liar.Visited);
    }

    /// <summary>Constructs a possibly hostile observation row without granting policy authority.</summary>
    /// <param name="id">The observation identity, including deliberately malformed values.</param>
    /// <returns>An untrusted observation record.</returns>
    private static KeyValuePair<string, (string Current, bool Known, string Live, bool LiveKnown)> ObservedRow(string id) =>
        new(id, ("Not scanned", false, string.Empty, false));

    private static HashSet<string> EmptyIds() => new(StringComparer.Ordinal);

    private static Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> EmptyObservations() =>
        new(StringComparer.Ordinal);

    private static void Inspect(bool reconciliation, IReadOnlyList<CatalogEntry> records, IReadOnlySet<string> selected)
    {
        if (reconciliation)
        {
            _ = SelectionReconciliation.Build(records, selected, EmptyIds(), false, 26300);
        }
        else
        {
            _ = SelectionPreview.Build(records, selected, 26300, EmptyObservations());
        }
    }

    private sealed class DishonestCatalog(IReadOnlyList<CatalogEntry> original, int reported, int yielded)
        : IReadOnlyList<CatalogEntry>
    {
        public int Count => reported;

        public int Visited { get; private set; }

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            for (int index = 0; index < yielded; index++)
            {
                this.Visited++;
                yield return original[index % original.Count];
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    private sealed class DishonestSet(string[] values, int reported) : IReadOnlySet<string>
    {
        private readonly HashSet<string> actual = new(values, StringComparer.Ordinal);

        public int Count => reported;

        public int Visited { get; private set; }

        public bool Contains(string item) => this.actual.Contains(item);

        public bool IsProperSubsetOf(IEnumerable<string> other) => this.actual.IsProperSubsetOf(other);

        public bool IsProperSupersetOf(IEnumerable<string> other) => this.actual.IsProperSupersetOf(other);

        public bool IsSubsetOf(IEnumerable<string> other) => this.actual.IsSubsetOf(other);

        public bool IsSupersetOf(IEnumerable<string> other) => this.actual.IsSupersetOf(other);

        public bool Overlaps(IEnumerable<string> other) => this.actual.Overlaps(other);

        public bool SetEquals(IEnumerable<string> other) => this.actual.SetEquals(other);

        public IEnumerator<string> GetEnumerator()
        {
            foreach (string id in values)
            {
                this.Visited++;
                yield return id;
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    private sealed class DishonestObservations(int reported) :
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>
    {
        private readonly Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> actual =
            new(StringComparer.Ordinal)
            {
                ["R001"] = ("Unknown", false, string.Empty, false),
            };

        public int Count => reported;

        public int Visited { get; private set; }

        public IEnumerable<string> Keys => this.actual.Keys;

        public IEnumerable<(string Current, bool Known, string Live, bool LiveKnown)> Values => this.actual.Values;

        public (string Current, bool Known, string Live, bool LiveKnown) this[string key] => this.actual[key];

        public bool ContainsKey(string key) => this.actual.ContainsKey(key);

        public bool TryGetValue(string key, out (string Current, bool Known, string Live, bool LiveKnown) value) =>
            this.actual.TryGetValue(key, out value);

        public IEnumerator<KeyValuePair<string, (string Current, bool Known, string Live, bool LiveKnown)>> GetEnumerator()
        {
            foreach (var item in this.actual)
            {
                this.Visited++;
                yield return item;
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    /// <summary>Provides a bounded but deliberately dishonest read-only map for adversarial qualification.</summary>
    private sealed class HostileObservationMap(
        int initialCount,
        int countAfterEnumeration,
        KeyValuePair<string, (string Current, bool Known, string Live, bool LiveKnown)>[] entries)
        : IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>
    {
        public int Count => this.Visited == 0 ? initialCount : countAfterEnumeration;

        public int Visited { get; private set; }

        public IEnumerable<string> Keys => entries.Select(row => row.Key);

        public IEnumerable<(string Current, bool Known, string Live, bool LiveKnown)> Values => entries.Select(row => row.Value);

        public (string Current, bool Known, string Live, bool LiveKnown) this[string key] =>
            entries.First(row => string.Equals(row.Key, key, StringComparison.Ordinal)).Value;

        public bool ContainsKey(string key) => entries.Any(row => string.Equals(row.Key, key, StringComparison.Ordinal));

        public bool TryGetValue(string key, out (string Current, bool Known, string Live, bool LiveKnown) value)
        {
            foreach (var row in entries)
            {
                if (string.Equals(row.Key, key, StringComparison.Ordinal))
                {
                    value = row.Value;
                    return true;
                }
            }

            value = default;
            return false;
        }

        public IEnumerator<KeyValuePair<string, (string Current, bool Known, string Live, bool LiveKnown)>> GetEnumerator()
        {
            foreach (var entry in entries)
            {
                this.Visited++;
                yield return entry;
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
