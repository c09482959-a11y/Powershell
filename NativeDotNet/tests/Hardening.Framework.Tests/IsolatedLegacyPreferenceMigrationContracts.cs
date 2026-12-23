// <copyright file="IsolatedLegacyPreferenceMigrationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using System.Text;
using Xunit;

/// <summary>Strict copy-only legacy JSON to encrypted DPAPI tests: disposable build-output trees only.</summary>
public sealed class IsolatedLegacyPreferenceMigrationContracts
{
    private const string LegacyName = "application-preferences.json";
    private const string DestinationName = "isolated-preferences.envelope";
    private const string GateName = ".isolated-preferences.lock";

    /// <summary>Verifies strict legacy copy round trip retains original and protects new generation.</summary>
    [Fact]
    public void StrictLegacyCopyRoundTripRetainsOriginalAndProtectsNewGeneration()
    {
        InScratch(directory =>
        {
            var original = ApplicationPreferencePreviewCodec.Defaults() with
            {
                Theme = "Enterprise Light",
                Density = "Compact",
                AssessmentTimeoutSeconds = 75,
                RememberLastPage = true,
            };
            byte[] plaintext = Encoding.UTF8.GetBytes(ApplicationPreferencePreviewCodec.Export(original));
            string source = Path.Combine(directory, LegacyName);
            File.WriteAllBytes(source, plaintext);
            LegacyPreferenceMigrationSnapshot preview = IsolatedLegacyPreferenceMigration.Preview(directory);
            Assert.Equal(original, preview.Draft);
            Assert.Equal(plaintext.Length, preview.SourceBytes);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(plaintext)), preview.SourceSha256);
            Assert.False(File.Exists(Path.Combine(directory, DestinationName)));
            Guid destination = Guid.NewGuid();
            LegacyPreferenceMigrationSnapshot result =
                IsolatedLegacyPreferenceMigration.MigrateCopy(directory, preview.SourceSha256, destination);
            Assert.Equal(preview, result);
            Assert.Equal(plaintext, File.ReadAllBytes(source));
            byte[] cipher = File.ReadAllBytes(Path.Combine(directory, DestinationName));
            Assert.True(cipher.AsSpan().IndexOf(Encoding.UTF8.GetBytes("Enterprise Light")) < 0);
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            Assert.Equal(original, store.Load(destination));
            Assert.Throws<InvalidDataException>(() => store.Load(Guid.NewGuid()));
            Assert.Empty(Directory.EnumerateFiles(directory, "*.pending"));
        });
    }

    /// <summary>Verifies invalid or incomplete legacy schema never creates encrypted output.</summary>
    /// <param name="input">Input used by this test contract.</param>
    [Theory]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("{\"schemaVersion\":1}")]
    [InlineData("{\"schemaVersion\":1,\"schemaVersion\":1}")]
    [InlineData("not-json")]
    [InlineData("{\"notificationsEnabled\":true}")]
    public void InvalidOrIncompleteLegacySchemaNeverCreatesEncryptedOutput(string input)
    {
        InScratch(directory =>
        {
            File.WriteAllText(Path.Combine(directory, LegacyName), input);
            Assert.Throws<InvalidDataException>(() => IsolatedLegacyPreferenceMigration.Preview(directory));
            Assert.False(File.Exists(Path.Combine(directory, DestinationName)));
        });
    }

    /// <summary>Verifies privileged or unknown legacy property is not silently dropped.</summary>
    [Fact]
    public void PrivilegedOrUnknownLegacyPropertyIsNotSilentlyDropped()
    {
        InScratch(directory =>
        {
            string valid = ApplicationPreferencePreviewCodec.Export(
                ApplicationPreferencePreviewCodec.Defaults());
            string malicious = valid.Replace(
                "\"schemaVersion\": 1",
                "\"schemaVersion\": 1, \"applySecurityPolicies\": true",
                StringComparison.Ordinal);
            Assert.NotEqual(valid, malicious, StringComparer.Ordinal);
            File.WriteAllText(Path.Combine(directory, LegacyName), malicious);
            Assert.Throws<InvalidDataException>(() => IsolatedLegacyPreferenceMigration.Preview(directory));
            Assert.False(File.Exists(Path.Combine(directory, DestinationName)));
        });
    }

    /// <summary>Verifies too large or invalid utf 8 legacy source fails closed.</summary>
    [Fact]
    public void TooLargeOrInvalidUtf8LegacySourceFailsClosed()
    {
        InScratch(directory =>
        {
            string source = Path.Combine(directory, LegacyName);
            File.WriteAllBytes(source, new byte[4097]);
            Assert.Throws<InvalidDataException>(() => IsolatedLegacyPreferenceMigration.Preview(directory));
            File.WriteAllBytes(source, new byte[] { 0xFF, 0xFE, 0xFF });
            Assert.Throws<InvalidDataException>(() => IsolatedLegacyPreferenceMigration.Preview(directory));
            Assert.False(File.Exists(Path.Combine(directory, DestinationName)));
        });
    }

    /// <summary>Verifies mismatched or noncanonical fingerprint cannot cause migration.</summary>
    [Fact]
    public void MismatchedOrNoncanonicalFingerprintCannotCauseMigration()
    {
        InScratch(directory =>
        {
            var draft = ApplicationPreferencePreviewCodec.Defaults();
            string source = Path.Combine(directory, LegacyName);
            File.WriteAllText(source, ApplicationPreferencePreviewCodec.Export(draft));
            string original = IsolatedLegacyPreferenceMigration.Preview(directory).SourceSha256;
            Guid generation = Guid.NewGuid();
            Assert.Throws<InvalidDataException>(() =>
                IsolatedLegacyPreferenceMigration.MigrateCopy(directory, original.ToUpperInvariant(), generation));
            Assert.Throws<InvalidDataException>(() =>
                IsolatedLegacyPreferenceMigration.MigrateCopy(directory, new string('0', 64), generation));
            File.WriteAllText(source, ApplicationPreferencePreviewCodec.Export(draft with
            {
                AssessmentTimeoutSeconds = 57,
            }));
            Assert.Throws<InvalidDataException>(() =>
                IsolatedLegacyPreferenceMigration.MigrateCopy(directory, original, generation));
            Assert.False(File.Exists(Path.Combine(directory, DestinationName)));
        });
    }

    /// <summary>Verifies existing encrypted destination cannot be downgraded to legacy.</summary>
    [Fact]
    public void ExistingEncryptedDestinationCannotBeDowngradedToLegacy()
    {
        InScratch(directory =>
        {
            var original = ApplicationPreferencePreviewCodec.Defaults();
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            Guid generation = Guid.NewGuid();
            store.Save(original, generation, Guid.Empty);
            byte[] protectedBefore = File.ReadAllBytes(Path.Combine(directory, DestinationName));
            File.WriteAllText(
                Path.Combine(directory, LegacyName),
                ApplicationPreferencePreviewCodec.Export(original with { AssessmentTimeoutSeconds = 88 }));
            var snapshot = IsolatedLegacyPreferenceMigration.Preview(directory);
            Assert.Throws<InvalidDataException>(() =>
                IsolatedLegacyPreferenceMigration.MigrateCopy(directory, snapshot.SourceSha256, Guid.NewGuid()));
            Assert.Equal(protectedBefore, File.ReadAllBytes(Path.Combine(directory, DestinationName)));
            Assert.Equal(original, store.Load(generation));
        });
    }

    /// <summary>Verifies fault before commit retains legacy and leaves no encrypted candidate.</summary>
    [Fact]
    public void FaultBeforeCommitRetainsLegacyAndLeavesNoEncryptedCandidate()
    {
        InScratch(directory =>
        {
            byte[] legacy = Encoding.UTF8.GetBytes(
                ApplicationPreferencePreviewCodec.Export(ApplicationPreferencePreviewCodec.Defaults()));
            string source = Path.Combine(directory, LegacyName);
            File.WriteAllBytes(source, legacy);
            var snapshot = IsolatedLegacyPreferenceMigration.Preview(directory);
            Assert.Throws<IOException>(() => IsolatedLegacyPreferenceMigration.MigrateCopy(
                directory,
                snapshot.SourceSha256,
                Guid.NewGuid(),
                () => throw new IOException("disposable migration pre-commit fault")));
            Assert.Equal(legacy, File.ReadAllBytes(source));
            Assert.False(File.Exists(Path.Combine(directory, DestinationName)));
            Assert.Empty(Directory.EnumerateFiles(directory, "*.pending"));
        });
    }

    /// <summary>Verifies held legacy source denies writes while encrypted copy commits.</summary>
    [Fact]
    public void HeldLegacySourceDeniesWritesWhileEncryptedCopyCommits()
    {
        InScratch(directory =>
        {
            var draft = ApplicationPreferencePreviewCodec.Defaults() with { AssessmentTimeoutSeconds = 67 };
            string source = Path.Combine(directory, LegacyName);
            File.WriteAllText(source, ApplicationPreferencePreviewCodec.Export(draft));
            byte[] expected = File.ReadAllBytes(source);
            var preview = IsolatedLegacyPreferenceMigration.Preview(directory);
            bool blocked = false;
            IsolatedLegacyPreferenceMigration.MigrateCopy(
                directory,
                preview.SourceSha256,
                Guid.NewGuid(),
                () =>
                {
                    try
                    {
                        using var competing = new FileStream(
                            source, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
                        competing.WriteByte((byte)'X');
                        competing.Flush(flushToDisk: true);
                    }
                    catch (IOException)
                    {
                        blocked = true;
                    }
                });
            Assert.True(blocked, "Legacy source must deny writers while encrypted commit executes.");
            Assert.Equal(expected, File.ReadAllBytes(source));
        });
    }

    /// <summary>Verifies held encrypted transaction lock rejects legacy migration.</summary>
    [Fact]
    public void HeldEncryptedTransactionLockRejectsLegacyMigration()
    {
        InScratch(directory =>
        {
            string source = Path.Combine(directory, LegacyName);
            File.WriteAllText(
                source,
                ApplicationPreferencePreviewCodec.Export(ApplicationPreferencePreviewCodec.Defaults()));
            var snapshot = IsolatedLegacyPreferenceMigration.Preview(directory);

            // Initialize only the disposable lock file; leave encrypted destination absent.
            using (
                var gate = new FileStream(
                    Path.Combine(directory, GateName),
                    FileMode.OpenOrCreate,
                    FileAccess.ReadWrite,
                    FileShare.None))
            {
                Assert.Throws<IOException>(() =>
                    IsolatedLegacyPreferenceMigration.MigrateCopy(
                        directory, snapshot.SourceSha256, Guid.NewGuid()));
            }

            Assert.False(File.Exists(Path.Combine(directory, DestinationName)));
            Assert.NotEmpty(File.ReadAllText(source));
        });
    }

    /// <summary>Verifies missing or unapproved legacy root cannot create profile files.</summary>
    [Fact]
    public void MissingOrUnapprovedLegacyRootCannotCreateProfileFiles()
    {
        string absent = Path.Combine(
            AppContext.BaseDirectory,
            "NativeProtectedPreferenceScratch",
            Guid.NewGuid().ToString("N"));
        Assert.Throws<InvalidDataException>(() => IsolatedLegacyPreferenceMigration.Preview(absent));
        Assert.False(Directory.Exists(absent));
        Assert.Throws<InvalidDataException>(() => IsolatedLegacyPreferenceMigration.Preview(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)));
    }

    private static void InScratch(Action<string> action)
    {
        string folder = Path.Combine(
            AppContext.BaseDirectory,
            "NativeProtectedPreferenceScratch",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            action(folder);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
