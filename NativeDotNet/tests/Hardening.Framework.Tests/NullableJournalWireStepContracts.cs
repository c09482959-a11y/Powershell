// <copyright file="NullableJournalWireStepContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

/// <summary>Rejects missing or null steps in the untrusted, unauthenticated journal wire envelope.</summary>
public sealed class NullableJournalWireStepContracts
{
    /// <summary>Malformed step arrays cannot be materialized as captured journal evidence.</summary>
    /// <param name="nullArray">Whether the wire step collection is null instead of containing a null element.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void NullJournalWireStepOrArrayIsRejected(bool nullArray)
    {
        var catalog = Catalog.LoadEmbedded();
        var step = new CapturedStep(
            catalog[0].Id,
            new string('A', 64),
            new string('B', 64),
            StepPhase.Captured);
        var journal = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, [step], catalog);
        var document = JsonNode.Parse(JournalCodec.Encode(journal))!.AsObject();
        if (nullArray)
        {
            document["Steps"] = null;
        }
        else
        {
            document["Steps"]!.AsArray().Insert(0, null);
        }

        var malformed = JsonSerializer.SerializeToUtf8Bytes(document);
        var failure = Assert.Throws<InvalidDataException>(() => JournalCodec.Decode(malformed, catalog));
        Assert.Equal("Invalid journal schema.", failure.Message);
    }
}
