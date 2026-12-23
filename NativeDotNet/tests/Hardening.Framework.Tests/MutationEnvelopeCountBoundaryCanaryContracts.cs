// <copyright file="MutationEnvelopeCountBoundaryCanaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Boundary probes against dishonest untrusted mutation-request collections.</summary>
public sealed class MutationEnvelopeCountBoundaryCanaryContracts
{
    /// <summary>An empty declared control set must be rejected before invoking untrusted enumeration.</summary>
    [Fact]
    public void ZeroReportedControlsMustNeverEnterUntrustedEnumerator()
    {
        var ids = new EmptyButUnsafeList();
        var request = new MutationEnvelope(Guid.NewGuid(), "Apply", Catalog.ExpectedHash, ids);

        MutationInspection result = MutationEnvelopeInspector.Inspect(request);

        Assert.False(result.StructurallyValid);
        Assert.Contains("Missing or oversized control set.", result.Blockers, StringComparer.Ordinal);
        Assert.Equal(0, ids.EnumerationAttempts);
        Assert.False(BrokerAdmissionGate.Assess(request).Permitted);
        Assert.Equal(0, ids.EnumerationAttempts);
    }

    /// <summary>A full catalog enumeration cannot conceal a smaller declared population.</summary>
    [Fact]
    public void EntireCatalogWithUnderreportedCountIsRejected()
    {
        string[] admitted = Catalog.LoadEmbedded().Select(entry => entry.Id).ToArray();
        Assert.Equal(342, admitted.Length);
        var ids = new UnderreportedCompleteList(admitted);
        var request = new MutationEnvelope(Guid.NewGuid(), "Reset", Catalog.ExpectedHash, ids);

        MutationInspection result = MutationEnvelopeInspector.Inspect(request);

        Assert.False(result.StructurallyValid);
        Assert.Contains(
            "Control list count does not match enumerated controls.",
            result.Blockers,
            StringComparer.Ordinal);
        Assert.False(BrokerAdmissionGate.Assess(request).Permitted);
    }

    private sealed class EmptyButUnsafeList : IReadOnlyList<string>
    {
        public int EnumerationAttempts { get; private set; }

        public int Count => 0;

        public string this[int index] => throw new NotSupportedException("Caller indexer is untrusted.");

        public IEnumerator<string> GetEnumerator()
        {
            this.EnumerationAttempts++;
            throw new InvalidOperationException("Unexpected read of an empty untrusted list.");
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    private sealed class UnderreportedCompleteList(string[] admitted) : IReadOnlyList<string>
    {
        public int Count => admitted.Length - 1;

        public string this[int index] => throw new NotSupportedException("Caller indexer is untrusted.");

        public IEnumerator<string> GetEnumerator() =>
            ((IEnumerable<string>)admitted).GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
