// <copyright file="MutationDishonestControlPopulationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Hardening.Domain;
using Hardening.Privileged;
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
        IReadOnlyList<string> dishonest = new DishonestControlList(1, ids.Append(ids[0]).ToArray());
        var assessed = MutationEnvelopeInspector.Inspect(Intent(dishonest));
        Assert.False(assessed.StructurallyValid);
        Assert.Contains("Missing or oversized control set.", assessed.Blockers, StringComparer.Ordinal);
        Assert.False(BrokerAdmissionGate.Assess(Intent(dishonest)).Permitted);
    }

    /// <summary>When enumeration agrees with the reported size, structural validity still grants no authority.</summary>
    [Fact]
    public void SingleCanonicalControlRemainsStructurallyValidAndNeverAuthorized()
    {
        string id = Catalog.LoadEmbedded()[0].Id;
        IReadOnlyList<string> ids = new DishonestControlList(1, new[] { id });
        Assert.True(MutationEnvelopeInspector.Inspect(Intent(ids)).StructurallyValid);
        Assert.False(BrokerAdmissionGate.Assess(Intent(ids)).Permitted);
    }

    private static MutationEnvelope Intent(IReadOnlyList<string> ids)
        => new(Guid.NewGuid(), "Apply", Catalog.ExpectedHash, ids);

    private sealed class DishonestControlList(int reportedCount, string[] enumerated) : IReadOnlyList<string>
    {
        public int Count => reportedCount;

        public string this[int index] => enumerated[index];

        public IEnumerator<string> GetEnumerator() => ((IEnumerable<string>)enumerated).GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
