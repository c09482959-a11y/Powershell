// <copyright file="JournalStoreReadAndInitializationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using Xunit;

/// <summary>Exercises authenticated journal reads and initial write denial in disposable directories.</summary>
public sealed class JournalStoreReadAndInitializationContracts
{
    /// <summary>The legacy read path accepts only a correctly authenticated, expected initial envelope.</summary>
    [Fact]
    public void GenerationOnlyReadRoundTripsExactInitialJournal()
    {
        WithFixture((store, initial, key, _) =>
        {
            store.Initialize(initial, key);
            RecoveryJournal recovered = store.Load(initial.OperationId, 1, key, Catalog.LoadEmbedded());
            Assert.Equal(initial.OperationId, recovered.OperationId);
            Assert.Equal(initial.Steps.Count, recovered.Steps.Count);
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>A generation-only reader rejects untrusted expected identity or key inputs.</summary>
    /// <param name="scenario">The deliberately forged caller input.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void GenerationOnlyReadRejectsForgedExpectations(int scenario)
    {
        WithFixture((store, initial, key, folder) =>
        {
            _ = store.InitializeAnchored(initial, key);
            string path = Path.Combine(folder, "journal.bin");
            var originalBytes = File.ReadAllBytes(path);
            var expectedOperation = scenario == 0 ? Guid.NewGuid() : initial.OperationId;
            ulong generation = scenario switch
            {
                1 => 2,
                3 => 0,
                _ => 1,
            };
            var usedKey = scenario == 2 ? new byte[32] : key;
            Assert.Throws<InvalidDataException>(() =>
                store.Load(expectedOperation, generation, usedKey, Catalog.LoadEmbedded()));
            Assert.Equal(originalBytes, File.ReadAllBytes(path));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>Repeated legacy initialization cannot overwrite a previously sealed journal.</summary>
    [Fact]
    public void LegacyInitializeCannotOverwriteInitialJournal()
    {
        WithFixture((store, initial, key, folder) =>
        {
            store.Initialize(initial, key);
            string path = Path.Combine(folder, "journal.bin");
            var originalBytes = File.ReadAllBytes(path);
            Assert.Throws<InvalidOperationException>(() => store.Initialize(initial, key));
            Assert.Equal(originalBytes, File.ReadAllBytes(path));
        });
    }

    /// <summary>An initial journal with a noncaptured phase is denied before storage creation.</summary>
    [Fact]
    public void AnchoredInitializeRejectsIntentWithoutOriginalCapture()
    {
        WithFixture((store, initial, key, folder) =>
        {
            var first = initial.Steps[0];
            var proposed = initial.RecordIntent(first.Id, first.BeforeDigest);
            Assert.Throws<InvalidDataException>(() => store.InitializeAnchored(proposed, key));
            Assert.False(File.Exists(Path.Combine(folder, "journal.bin")));
            Assert.False(File.Exists(Path.Combine(folder, "journal.pending")));
        });
    }

    /// <summary>Corruption of a previously authenticated journal never produces an accepted read.</summary>
    [Fact]
    public void GenerationOnlyReadRejectsTamperedEnvelope()
    {
        WithFixture((store, initial, key, folder) =>
        {
            _ = store.InitializeAnchored(initial, key);
            string path = Path.Combine(folder, "journal.bin");
            var damaged = File.ReadAllBytes(path);
            damaged[^1] ^= 1;
            File.WriteAllBytes(path, damaged);
            Assert.Throws<InvalidDataException>(() =>
                store.Load(initial.OperationId, 1, key, Catalog.LoadEmbedded()));
            Assert.Equal(damaged, File.ReadAllBytes(path));
        });
    }

    private static void WithFixture(Action<JournalFileStore, RecoveryJournal, byte[], string> action)
    {
        string directory = Path.Combine(
            Path.GetTempPath(), "Hardening-Read-Journal-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var catalog = Catalog.LoadEmbedded();
            var registry = catalog.Where(row =>
                string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
                string.Equals(row.Scope, "Computer", StringComparison.Ordinal)).Take(2).ToArray();
            Assert.Equal(2, registry.Length);
            byte[] original = [80, 82, 101, 103, 1, 0, 0, 0];
            var rehearsal = RegistryPolTransactionRehearsal.Create(
                original, registry, "Computer", Guid.NewGuid());
            using var store = new JournalFileStore(directory);
            action(store, rehearsal.CapturedJournal, key, directory);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            Directory.Delete(directory, recursive: true);
        }
    }
}
