// <copyright file="LegacyJournalDenyMatrixContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using Xunit;

/// <summary>Checks that obsolete write entrypoints cannot bypass original-state custody, even with forged inputs.</summary>
public sealed class LegacyJournalDenyMatrixContracts
{
    /// <summary>Generation-only legacy writes always reject, with or without an immutable original.</summary>
    /// <param name="variation">The untrusted value or trust-state variant.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    public void UnbackedGenerationWriteNeverAdmitsMalformedInputs(int variation) =>
        CheckLegacy(anchored: false, variation);

    /// <summary>Legacy anchored writes always reject, including forged external anchor expectations.</summary>
    /// <param name="variation">The untrusted value or trust-state variant.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    public void UnbackedAnchoredWriteNeverAdmitsMalformedInputs(int variation) =>
        CheckLegacy(anchored: true, variation);

    private static void CheckLegacy(bool anchored, int variation)
    {
        var catalog = Catalog.LoadEmbedded();
        var controls = catalog.Where(row =>
            string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "Computer", StringComparison.Ordinal)).Take(2).ToArray();
        Assert.Equal(2, controls.Length);

        // Both original-absent and original-captured states must preserve their storage bytes.
        foreach (bool originalCaptured in new[] { false, true })
        {
            var directory = Path.Combine(
                Path.GetTempPath(), "Hardening-Legacy-Deny-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                VerifyFixture(anchored, variation, originalCaptured, directory, catalog, controls);
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    private static void VerifyFixture(
        bool anchored,
        int variation,
        bool originalCaptured,
        string directory,
        IReadOnlyList<CatalogEntry> catalog,
        CatalogEntry[] controls)
    {
        var journalKey = RandomNumberGenerator.GetBytes(32);
        var policyKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            using var store = new JournalFileStore(directory);
            byte[] original = [80, 82, 101, 103, 1, 0, 0, 0];
            var rehearsal = RegistryPolTransactionRehearsal.Create(
                original, controls, "Computer", Guid.NewGuid());
            var initial = rehearsal.CapturedJournal;
            var step = initial.Steps[0];
            var proposed = initial.RecordIntent(step.Id, step.BeforeDigest);
            var anchor = store.InitializeAnchored(initial, journalKey);
            if (originalCaptured)
            {
                _ = store.StoreOriginalSnapshot(original, anchor, journalKey, policyKey, catalog);
            }

            var journalBefore = File.ReadAllBytes(Path.Combine(directory, "journal.bin"));
            var originalPath = Path.Combine(directory, "original.snapshot");
            var requirementPath = Path.Combine(directory, "original.required");
            var savedOriginal = File.Exists(originalPath) ? File.ReadAllBytes(originalPath) : null;
            var savedRequirement = File.Exists(requirementPath) ? File.ReadAllBytes(requirementPath) : null;
            var failure = AttemptLegacy(store, proposed, anchor, catalog, journalKey, anchored, variation);
            if (variation == 9)
            {
                Assert.IsType<ArgumentNullException>(failure);
            }
            else
            {
                Assert.IsType<InvalidOperationException>(failure);
            }

            Assert.Equal(journalBefore, File.ReadAllBytes(Path.Combine(directory, "journal.bin")));
            Assert.Equal(savedOriginal, File.Exists(originalPath) ? File.ReadAllBytes(originalPath) : null);
            Assert.Equal(savedRequirement, File.Exists(requirementPath) ? File.ReadAllBytes(requirementPath) : null);
            Assert.False(File.Exists(Path.Combine(directory, "journal.pending")));
            Assert.False(File.Exists(Path.Combine(directory, "original.pending")));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(journalKey);
            CryptographicOperations.ZeroMemory(policyKey);
        }
    }

    private static Exception? AttemptLegacy(
        JournalFileStore store,
        RecoveryJournal proposed,
        JournalAnchor anchor,
        IReadOnlyList<CatalogEntry> catalog,
        byte[] journalKey,
        bool anchored,
        int variation)
    {
        var alteredKey = variation switch
        {
            1 => new byte[32],
            2 => Array.Empty<byte>(),
            3 => new byte[1],
            _ => journalKey,
        };
        IReadOnlyList<CatalogEntry> claimedCatalog = variation switch
        {
            4 => Array.Empty<CatalogEntry>(),
            5 => null!,
            _ => catalog,
        };
        ulong generation = variation switch
        {
            6 => ulong.MaxValue,
            7 => 0,
            _ => anchor.Generation,
        };
        var externalAnchor = variation switch
        {
            6 => anchor with { Generation = ulong.MaxValue },
            7 => anchor with { OperationId = Guid.NewGuid() },
            8 => anchor with { EnvelopeSha256 = new string('a', 64) },
            _ => anchor,
        };
        if (variation == 9)
        {
            proposed = null!;
        }

        return Record.Exception(() =>
        {
            if (anchored)
            {
                _ = store.AdvanceAnchored(proposed, externalAnchor, alteredKey, claimedCatalog);
            }
            else
            {
                store.Advance(proposed, generation, alteredKey, claimedCatalog);
            }
        });
    }
}
