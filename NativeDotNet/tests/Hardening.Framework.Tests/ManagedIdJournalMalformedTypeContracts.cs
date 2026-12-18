// <copyright file="ManagedIdJournalMalformedTypeContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Hardening.Persistence;
using Xunit;

/// <summary>Untrusted JSON primitive types must fail closed with bounded data diagnostics.</summary>
public sealed class ManagedIdJournalMalformedTypeContracts
{
    /// <summary>A textual schema or sequence cannot escape decoding as an unhandled runtime exception.</summary>
    /// <param name="field">The required numeric field to falsify.</param>
    [Theory]
    [InlineData("Schema")]
    [InlineData("Sequence")]
    public void WrongPrimitiveTypeIsRejectedAsInvalidData(string field)
    {
        var state = new ManagedIdJournal(
            Guid.NewGuid(), 1, "Idle", Array.Empty<string>(), Array.Empty<string>());
        string json = Encoding.UTF8.GetString(ManagedIdJournalCodec.Encode(state));
        char quote = (char)34;
        string expected = $"{quote}{field}{quote}:1";
        string forged = $"{quote}{field}{quote}:{quote}1{quote}";
        Assert.Contains(expected, json, StringComparison.Ordinal);
        string modified = json.Replace(expected, forged, StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(
            () => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(modified)));
    }
}
