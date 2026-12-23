// <copyright file="IndependentDigestReceiptNullContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Rejects missing digest receipts supplied from independent trust boundaries.</summary>
public sealed class IndependentDigestReceiptNullContracts
{
    /// <summary>A missing journal digest cannot validate an anchor or deserialize journal bytes.</summary>
    [Fact]
    public void NullJournalAnchorDigestCannotAuthenticateEnvelope()
    {
        var anchor = new JournalAnchor(Guid.NewGuid(), 1, null);
        var failure = Assert.Throws<InvalidDataException>(() => JournalAnchorValidation.Open(
            new byte[64], anchor, new byte[32], Catalog.LoadEmbedded()));
        Assert.Equal("Invalid anchor or envelope.", failure.Message);
    }

    /// <summary>A missing immutable snapshot digest cannot pass public read-only evidence validation.</summary>
    [Fact]
    public void NullOriginalSnapshotReceiptDigestCannotAuthenticateEvidenceChain()
    {
        var operationId = Guid.NewGuid();
        var receipt = new OriginalPolicySnapshotAnchor(operationId, 1, null);
        var journalAnchor = new JournalAnchor(operationId, 1, new string('A', 64));
        var failure = Assert.Throws<InvalidDataException>(() => RegistryPolEvidenceChainInspector.Assess(
            null!,
            Array.Empty<byte>(),
            journalAnchor,
            new byte[32],
            new byte[64],
            receipt,
            new byte[32],
            null));
        Assert.Equal("Original snapshot receipt does not belong to the anchored journal.", failure.Message);
    }
}
