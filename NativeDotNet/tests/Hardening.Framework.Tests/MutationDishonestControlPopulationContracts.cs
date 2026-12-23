// <copyright file="MutationDishonestControlPopulationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Caller-controlled collection metadata never establishes a valid policy operation scope.</summary>
public sealed class MutationDishonestControlPopulationContracts
{
    /// <summary>A claimed nonempty list cannot conceal an empty enumerated scope.</summary>
    [Fact]
    public void NonemptyReportedCountCannotConcealEmptyEnumeration()
    {
        var ids = new DishonestControlList(1, Array.Empty<string>());
        var assessed = MutationEnvelopeInspector.Inspect(Intent(ids));
        Assert.False(assessed.StructurallyValid);
        Assert.Contains("Missing or oversized control set.", assessed.Blockers, StringComparer.Ordinal);
        Assert.False(BrokerAdmissionGate.Assess(Intent(ids)).Permitted);
    }

    /// <summary>A claimed one-item list cannot yield more than the catalog's 342 actual items.</summary>
    [Fact]
    public void OneReportedItemCannotConceal343EnumeratedControls()
    {
        string[] ids = Catalog.LoadEmbedded().Select(x => x.Id).ToArray();
        IReadOnlyList<string> dishonest = new DishonestControlList(1, [.. ids, ids[0]]);
        var assessed = MutationEnvelopeInspector.Inspect(Intent(dishonest));
        Assert.False(assessed.StructurallyValid);
        Assert.Contains("Missing or oversized control set.", assessed.Blockers, StringComparer.Ordinal);
        Assert.False(BrokerAdmissionGate.Assess(Intent(dishonest)).Permitted);
    }

    /// <summary>A nonempty enumerator must agree with the claimed count in both directions.</summary>
    /// <param name="reportedCount">The untrusted list count.</param>
    /// <param name="actualCount">The number of enumerated catalog IDs.</param>
    [Theory]
    [InlineData(1, 2)]
    [InlineData(2, 1)]
    public void MismatchedNonemptyCountIsRejected(int reportedCount, int actualCount)
    {
        string[] ids = Catalog.LoadEmbedded().Take(actualCount).Select(row => row.Id).ToArray();
        var intent = Intent(new DishonestControlList(reportedCount, ids));
        var assessed = MutationEnvelopeInspector.Inspect(intent);
        Assert.False(assessed.StructurallyValid);
        Assert.Contains("Control list count does not match enumerated controls.", assessed.Blockers, StringComparer.Ordinal);
        Assert.False(BrokerAdmissionGate.Assess(intent).Permitted);
    }

    /// <summary>Untrusted collection callbacks that throw must fail closed without escaping inspection.</summary>
    /// <param name="throwOnCount">Whether the count getter or the enumerator fails.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FailingCollectionCallbacksAreRejected(bool throwOnCount)
    {
        var intent = Intent(new FaultyControlList(throwOnCount));
        var inspected = MutationEnvelopeInspector.Inspect(intent);
        Assert.False(inspected.StructurallyValid);
        Assert.Contains(
            throwOnCount ? "Control list could not be inspected." : "Control list could not be enumerated.",
            inspected.Blockers,
            StringComparer.Ordinal);
        Assert.False(BrokerAdmissionGate.Assess(intent).Permitted);
    }

    /// <summary>When enumeration agrees with the reported size, structural validity still grants no authority.</summary>
    [Fact]
    public void SingleCanonicalControlRemainsStructurallyValidAndNeverAuthorized()
    {
        string id = Catalog.LoadEmbedded()[0].Id;
        IReadOnlyList<string> ids = new DishonestControlList(1, [id]);
        Assert.True(MutationEnvelopeInspector.Inspect(Intent(ids)).StructurallyValid);
        Assert.False(BrokerAdmissionGate.Assess(Intent(ids)).Permitted);
    }

    private static MutationEnvelope Intent(IReadOnlyList<string> ids)
        => new(Guid.NewGuid(), "Apply", Catalog.ExpectedHash, ids);

    private sealed class FaultyControlList(bool throwOnCount) : IReadOnlyList<string>
    {
        public int Count => throwOnCount ? throw new InvalidOperationException("untrusted count") : 1;

        public string this[int index] => throw new InvalidOperationException("untrusted item");

        public IEnumerator<string> GetEnumerator() => throw new InvalidOperationException("untrusted enumeration");

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    private sealed class DishonestControlList(int reportedCount, string[] enumerated) : IReadOnlyList<string>
    {
        public int Count => reportedCount;

        public string this[int index] => enumerated[index];

        public IEnumerator<string> GetEnumerator() => ((IEnumerable<string>)enumerated).GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
