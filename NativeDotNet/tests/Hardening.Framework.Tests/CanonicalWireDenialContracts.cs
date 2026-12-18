// <copyright file="CanonicalWireDenialContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text.Json;
using Xunit;

/// <summary>Exhaustive parsing-only JSON boundary tests against original policy identities.</summary>
public sealed class CanonicalWireDenialContracts
{
    /// <summary>Every original ID has a valid exact-schema representation that never grants execution.</summary>
    /// <param name="action">The declared untrusted operation.</param>
    [Theory]
    [InlineData("Apply")]
    [InlineData("Reset")]
    public void EveryCanonicalPolicyWireMessageRemainsUnprivileged(string action)
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Equal(342, catalog.Count);
        foreach (var entry in catalog)
        {
            var request = MutationEnvelopeWireParser.Parse(Wire(action, [entry.Id]));
            Assert.Equal(action, request.Action);
            Assert.Equal(entry.Id, Assert.Single(request.ControlIds!));
            var verdict = BrokerAdmissionGate.Assess(request);
            Assert.True(verdict.StructurallyValid);
            Assert.False(verdict.Permitted);
            Assert.Contains(verdict.Blockers, message => message.Contains("no mutation may execute", StringComparison.Ordinal));
        }
    }

    /// <summary>Even the entire 342-policy catalog cannot become an authorized wire operation.</summary>
    /// <param name="action">The untrusted declared operation.</param>
    [Theory]
    [InlineData("Apply")]
    [InlineData("Reset")]
    public void EntireCatalogWireMessageRemainsUnprivileged(string action)
    {
        var ids = Catalog.LoadEmbedded().Select(item => item.Id).ToArray();
        Assert.Equal(342, ids.Length);
        var encoded = Wire(action, ids);
        Assert.InRange(encoded.Length, 1, 8192);
        var parsed = MutationEnvelopeWireParser.Parse(encoded);
        Assert.Equal(ids, parsed.ControlIds);
        var result = BrokerAdmissionGate.Assess(parsed);
        Assert.True(result.StructurallyValid);
        Assert.False(result.Permitted);
    }

    /// <summary>A wire array beyond the admitted catalog is rejected before duplicate validation.</summary>
    [Fact]
    public void MoreThanAdmittedCatalogWireIdsAreRejectedByBound()
    {
        var catalog = Catalog.LoadEmbedded();
        var oversized = Enumerable.Repeat(catalog[0].Id, catalog.Count + 1).ToArray();
        var exception = Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Wire("Reset", oversized)));
        Assert.Equal("Invalid operation field types or bounds.", exception.Message);
    }

    /// <summary>Every adjacent catalog-order inversion is rejected at the native wire boundary.</summary>
    [Fact]
    public void AdjacentCatalogOrderInversionsCannotReachBroker()
    {
        var ids = Catalog.LoadEmbedded().Select(row => row.Id).ToArray();
        for (int index = 0; index < ids.Length - 1; index++)
        {
            var altered = (string[])ids.Clone();
            (altered[index], altered[index + 1]) = (altered[index + 1], altered[index]);
            Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Wire("Reset", altered)));
        }
    }

    /// <summary>Every duplicated original identity is rejected by the exact JSON parser.</summary>
    [Fact]
    public void DuplicateCanonicalPoliciesCannotReachBroker()
    {
        var ids = Catalog.LoadEmbedded().Select(row => row.Id).ToArray();
        foreach (var id in ids)
        {
            Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Wire("Apply", [id, id])));
        }
    }

    /// <summary>An additional privileged-command field is never admitted even for a known control.</summary>
    [Fact]
    public void UnknownPrivilegeFieldIsRejectedForCanonicalIdentity()
    {
        string id = Catalog.LoadEmbedded()[0].Id;
        var encoded = JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId = "11111111-1111-4111-8111-111111111111",
            Action = "Apply",
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = new[] { id },
            Executable = "powershell.exe",
        });
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(encoded));
    }

    private static byte[] Wire(string action, string[] ids) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        OperationId = "11111111-1111-4111-8111-111111111111",
        Action = action,
        CatalogHash = Catalog.ExpectedHash,
        ControlIds = ids,
    });
}
