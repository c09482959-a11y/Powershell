// <copyright file="BrokerFullCatalogDenialContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Exhaustive read-only broker-denial contracts across the original 342 control identities.</summary>
public sealed class BrokerFullCatalogDenialContracts
{
    /// <summary>Every individual original control stays denied even with a structurally valid envelope.</summary>
    /// <param name="action">An exactly named action that still lacks privileged authority.</param>
    [Theory]
    [InlineData("Apply")]
    [InlineData("Reset")]
    public void EveryOriginalIndividualControlFailsClosed(string action)
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Equal(342, catalog.Count);
        foreach (var row in catalog)
        {
            var envelope = new MutationEnvelope(Guid.NewGuid(), action, Catalog.ExpectedHash, [row.Id]);
            var inspection = MutationEnvelopeInspector.Inspect(envelope);
            Assert.True(inspection.StructurallyValid);
            var admission = BrokerAdmissionGate.Assess(envelope);
            Assert.True(admission.StructurallyValid);
            Assert.False(admission.Permitted);
            Assert.Contains(admission.Blockers, reason => reason.Contains("no mutation may execute", StringComparison.Ordinal));
        }
    }

    /// <summary>A complete, correctly ordered catalog does not become an authorized policy operation.</summary>
    /// <param name="action">Apply and Reset must both be denied until independent admission.</param>
    [Theory]
    [InlineData("Apply")]
    [InlineData("Reset")]
    public void EntireOriginalCatalogFailsClosed(string action)
    {
        var ids = Catalog.LoadEmbedded().Select(row => row.Id).ToArray();
        Assert.Equal(342, ids.Length);
        var request = new MutationEnvelope(Guid.NewGuid(), action, Catalog.ExpectedHash, ids);
        Assert.True(MutationEnvelopeInspector.Inspect(request).StructurallyValid);
        var result = BrokerAdmissionGate.Assess(request);
        Assert.True(result.StructurallyValid);
        Assert.False(result.Permitted);
        Assert.NotEmpty(result.Blockers);
    }

    /// <summary>Every individually managed original control remains without a verified Windows default.</summary>
    [Fact]
    public void EveryIndividualManagedResetScopeRemainsBlocked()
    {
        var catalog = Catalog.LoadEmbedded();
        foreach (var entry in catalog)
        {
            IReadOnlySet<string> managed = new HashSet<string>(StringComparer.Ordinal) { entry.Id };
            var result = Assert.Single(DefaultResetMapping.ForManaged(catalog, managed));
            Assert.Same(entry, result.Control);
            Assert.False(result.CanReset);
            Assert.Null(result.VerifiedDefaultPolicyState);
            Assert.Null(result.VerifiedDefaultEffectiveState);
        }
    }
}
