// <copyright file="UntrustedCollectionNullEntryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Rejects null entries inside attacker-controlled collections before any authorization.</summary>
public sealed class UntrustedCollectionNullEntryContracts
{
    /// <summary>A null managed-ID journal entry never becomes a trusted operation ID.</summary>
    [Fact]
    public void NullManagedJournalIdentityIsRejected()
    {
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", [null!], Array.Empty<string>());
        var failure = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Managed-ID journal identities must be unique canonical ordered IDs.", failure.Message);
    }

    /// <summary>Untrusted broker intent with a null control is structurally invalid and stays denied.</summary>
    [Fact]
    public void NullBrokerControlIdentityIsDenied()
    {
        var request = new MutationEnvelope(Guid.NewGuid(), "Apply", Catalog.ExpectedHash, [null!]);
        var result = MutationEnvelopeInspector.Inspect(request);
        Assert.False(result.StructurallyValid);
        Assert.Contains("Control identifier is not in the admitted catalog.", result.Blockers, StringComparer.Ordinal);
        Assert.Contains(result.Blockers, text => text.Contains("no operation may execute", StringComparison.Ordinal));
    }

    /// <summary>In-memory Registry.pol encoding cannot accept a null catalog item.</summary>
    [Fact]
    public void NullRegistryCandidateEntryIsRejected()
    {
        var row = Catalog.LoadEmbedded().First(item => string.Equals(item.Kind, "Registry", StringComparison.Ordinal));
        var failure = Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode([null!], row.Scope));
        Assert.Equal("Unadmitted, duplicate, reordered, or mixed-scope registry entry.", failure.Message);
    }
}
