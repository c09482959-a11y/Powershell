// <copyright file="IsolatedPreferenceOrphanInventoryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Independent fail-closed orphan inventory tests in disposable native scratch only.</summary>
public sealed class IsolatedPreferenceOrphanInventoryContracts
{
    /// <summary>Verifies empty admitted fixture remains read only and does not create storage.</summary>
    [Fact]
    public void EmptyAdmittedFixtureRemainsReadOnlyAndDoesNotCreateStorage()
    {
        InScratch(directory =>
        {
            var report = IsolatedPreferenceOrphanInventory.Inspect(directory);
            Assert.True(report.DirectoryAccepted);
            Assert.False(report.CommittedFilePresent);
            Assert.Equal(0, report.PendingFileCount);
            Assert.False(report.ManualRecoveryRequired);
            Assert.False(report.PersistenceAuthorized);
            Assert.Empty(Directory.EnumerateFileSystemEntries(directory));
        });
    }

    /// <summary>Verifies pending encrypted generation cannot become save approval.</summary>
    [Fact]
    public void PendingEncryptedGenerationCannotBecomeSaveApproval()
    {
        InScratch(directory =>
        {
            string path = Pending(directory);
            byte[] original = Enumerable.Repeat((byte)0xB1, 80).ToArray();
            File.WriteAllBytes(path, original);
            var report = IsolatedPreferenceOrphanInventory.Inspect(directory);
            Assert.True(report.DirectoryAccepted);
            Assert.Equal(1, report.PendingFileCount);
            Assert.False(report.CommittedFilePresent);
            Assert.True(report.ManualRecoveryRequired);
            Assert.False(report.PersistenceAuthorized);
            Assert.Equal(original, File.ReadAllBytes(path));
        });
    }

    /// <summary>Verifies committed generation and orphan remain unchanged by inspection.</summary>
    [Fact]
    public void CommittedGenerationAndOrphanRemainUnchangedByInspection()
    {
        InScratch(directory =>
        {
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            var preferences = ApplicationPreferencePreviewCodec.Defaults();
            Guid generation = Guid.NewGuid();
            store.Save(preferences, generation, Guid.Empty);
            string committed = Path.Combine(directory, "isolated-preferences.envelope");
            byte[] original = File.ReadAllBytes(committed);
            string orphan = Pending(directory);
            File.WriteAllBytes(orphan, Enumerable.Repeat((byte)0xA2, 80).ToArray());
            var report = IsolatedPreferenceOrphanInventory.Inspect(directory);
            Assert.True(report.DirectoryAccepted);
            Assert.True(report.CommittedFilePresent);
            Assert.Equal(1, report.PendingFileCount);
            Assert.True(report.ManualRecoveryRequired);
            Assert.False(report.PersistenceAuthorized);
            Assert.Equal(original, File.ReadAllBytes(committed));
            Assert.Equal(preferences, store.Load(generation));
            Assert.True(File.Exists(orphan));
        });
    }

    /// <summary>Verifies noncanonical transaction artifacts are rejected.</summary>
    /// <param name="fileName">Input used by this test contract.</param>
    [Theory]
    [InlineData(".not-a-guid.pending")]
    [InlineData("suspicious.txt")]
    [InlineData(".aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.PENDING")]
    [InlineData(".FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF.pending")]
    public void NoncanonicalTransactionArtifactsAreRejected(string fileName)
    {
        InScratch(directory =>
        {
            File.WriteAllBytes(
                Path.Combine(directory, fileName),
                Enumerable.Repeat((byte)0xA5, 80).ToArray());
            var report = IsolatedPreferenceOrphanInventory.Inspect(directory);
            Assert.False(report.DirectoryAccepted);
            Assert.True(report.ManualRecoveryRequired);
            Assert.False(report.PersistenceAuthorized);
        });
    }

    /// <summary>Verifies empty truncated and oversized pending artifacts fail closed.</summary>
    /// <param name="bytes">Input used by this test contract.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(56)]
    [InlineData(25001)]
    public void EmptyTruncatedAndOversizedPendingArtifactsFailClosed(int bytes)
    {
        InScratch(directory =>
        {
            File.WriteAllBytes(Pending(directory), new byte[bytes]);
            var report = IsolatedPreferenceOrphanInventory.Inspect(directory);
            Assert.False(report.DirectoryAccepted);
            Assert.True(report.ManualRecoveryRequired);
            Assert.False(report.PersistenceAuthorized);
        });
    }

    /// <summary>Verifies orphan flood exceeding bound is not classified as safe.</summary>
    [Fact]
    public void OrphanFloodExceedingBoundIsNotClassifiedAsSafe()
    {
        InScratch(directory =>
        {
            for (int i = 0; i < 17; i++)
            {
                File.WriteAllBytes(Pending(directory), new byte[80]);
            }

            var report = IsolatedPreferenceOrphanInventory.Inspect(directory);
            Assert.False(report.DirectoryAccepted);
            Assert.True(report.ManualRecoveryRequired);
            Assert.False(report.PersistenceAuthorized);
        });
    }

    /// <summary>Verifies fixture cannot be redirected into current user profile or nonexistent path.</summary>
    [Fact]
    public void FixtureCannotBeRedirectedIntoCurrentUserProfileOrNonexistentPath()
    {
        string outside = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        Assert.Throws<InvalidDataException>(() => IsolatedPreferenceOrphanInventory.Inspect(outside));
        string nonexistent = Path.Combine(
            AppContext.BaseDirectory,
            "NativeProtectedPreferenceScratch",
            Guid.NewGuid().ToString("N"));
        Assert.Throws<InvalidDataException>(() => IsolatedPreferenceOrphanInventory.Inspect(nonexistent));
        Assert.False(Directory.Exists(nonexistent));
    }

    private static string Pending(string directory) =>
        Path.Combine(directory, "." + Guid.NewGuid().ToString("N") + ".pending");

    private static void InScratch(Action<string> act)
    {
        string directory = Path.Combine(
            AppContext.BaseDirectory,
            "NativeProtectedPreferenceScratch",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            act(directory);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
