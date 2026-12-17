// <copyright file="JournalAnchorValidation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Security.Cryptography;
using Hardening.Domain;

/// <summary>Compares journal evidence with a supplied anchor without establishing the trustworthiness of that anchor.</summary>
public static class JournalAnchorValidation
{
    /// <summary>Checks the envelope against the supplied anchor and decodes the journal.</summary>
    /// <param name="envelope">The encoded envelope.</param>
    /// <param name="expected">The independently supplied expected anchor.</param>
    /// <param name="key">The supplied authentication key.</param>
    /// <param name="catalog">The catalog used for validation.</param>
    /// <returns>The validated journal representation.</returns>
    public static RecoveryJournal Open(byte[] envelope, JournalAnchor expected, ReadOnlySpan<byte> key, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(envelope);
        if (expected.OperationId == Guid.Empty || expected.Generation == 0 || expected.EnvelopeSha256 is null || expected.EnvelopeSha256.Length != 64 ||
            !expected.EnvelopeSha256.All(char.IsAsciiHexDigit) || envelope.Length is < 64 or > 500064)
        {
            throw new InvalidDataException("Invalid anchor or envelope.");
        }

        var snapshot = (byte[])envelope.Clone();
        var digest = SHA256.HashData(snapshot);
        if (!CryptographicOperations.FixedTimeEquals(digest, Convert.FromHexString(expected.EnvelopeSha256)))
        {
            throw new InvalidDataException("Journal does not match independently supplied anchor.");
        }

        return AuthenticatedJournal.Open(snapshot, expected.OperationId, expected.Generation, key, catalog);
    }
}
