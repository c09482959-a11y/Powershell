// <copyright file="AllCatalogBrokerBoundaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Privileged;
using Xunit;

/// <summary>Exercises every original control identity against the service-free, fail-closed broker boundary.</summary>
public sealed class AllCatalogBrokerBoundaryContracts
{
    private static readonly string[] OriginalIds = Catalog.LoadEmbedded().Select(row => row.Id).ToArray();

    /// <summary>Every original control may be recognized structurally but never authorized.</summary>
    [Fact]
    public void EveryOriginalControlIsNonExecutableForBothDeclaredActions()
    {
        Assert.Equal(342, OriginalIds.Length);
        foreach (var id in OriginalIds)
        {
            foreach (var action in new[] { "Apply", "Reset" })
            {
                var intent = Request(action, [id]);
                var inspected = MutationEnvelopeInspector.Inspect(intent);
                Assert.True(inspected.StructurallyValid);
                Assert.Contains(inspected.Blockers, reason =>
                    reason.Contains("no operation may execute", StringComparison.Ordinal));
                var broker = BrokerAdmissionGate.Assess(intent);
                Assert.True(broker.StructurallyValid);
                Assert.False(broker.Permitted);
                Assert.NotEmpty(broker.Blockers);
            }
        }
    }

    /// <summary>At the exact maximum count, original order remains only an untrusted structural observation.</summary>
    [Fact]
    public void ExactFullCatalogAndOversizedCatalogRemainFailClosed()
    {
        var complete = Request("Reset", OriginalIds);
        Assert.True(MutationEnvelopeInspector.Inspect(complete).StructurallyValid);
        Assert.False(BrokerAdmissionGate.Assess(complete).Permitted);
        var oversized = Request("Apply", [.. OriginalIds, OriginalIds[0]]);
        Assert.False(MutationEnvelopeInspector.Inspect(oversized).StructurallyValid);
        Assert.False(BrokerAdmissionGate.Assess(oversized).Permitted);
    }

    /// <summary>Each adjacent transposition of the complete original catalog is structurally rejected.</summary>
    [Fact]
    public void EveryAdjacentOrderSwapInCompleteCatalogIsRejected()
    {
        for (int index = 0; index < OriginalIds.Length - 1; index++)
        {
            var permuted = (string[])OriginalIds.Clone();
            (permuted[index], permuted[index + 1]) = (permuted[index + 1], permuted[index]);
            var inspected = MutationEnvelopeInspector.Inspect(Request("Apply", permuted));
            Assert.False(inspected.StructurallyValid);
            Assert.False(BrokerAdmissionGate.Assess(Request("Reset", permuted)).Permitted);
        }
    }

    /// <summary>Every catalog slot rejects an unknown replacement and a duplicate neighbor.</summary>
    [Fact]
    public void EveryCatalogSlotRejectsIdentitySubstitutionAndDuplication()
    {
        for (int index = 0; index < OriginalIds.Length; index++)
        {
            var unknown = (string[])OriginalIds.Clone();
            unknown[index] = "NOT-IN-CATALOG";
            Assert.False(MutationEnvelopeInspector.Inspect(Request("Apply", unknown)).StructurallyValid);

            var duplicate = (string[])OriginalIds.Clone();
            duplicate[index] = OriginalIds[index == 0 ? 1 : index - 1];
            Assert.False(MutationEnvelopeInspector.Inspect(Request("Reset", duplicate)).StructurallyValid);
        }
    }

    private static MutationEnvelope Request(string action, IReadOnlyList<string> ids) =>
        new(Guid.Parse("7f10be4f-6029-4c12-983b-27808fe41f62"), action, Catalog.ExpectedHash, ids);
}
