// <copyright file="IsolatedProtectedPreferenceDraftStoreContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using System.Text;
using Xunit;

/// <summary>Real DPAPI + write-through atomic-replace tests in disposable build-output directories only.</summary>
public sealed class IsolatedProtectedPreferenceDraftStoreContracts
{
    private const string DataName = "isolated-preferences.envelope";
    private const string GateName = ".isolated-preferences.lock";
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Verifies first generation writes only encrypted binary and authenticates exact generation.</summary>
    [Fact]
    public void FirstGenerationWritesOnlyEncryptedBinaryAndAuthenticatesExactGeneration()
    {
        InScratch(directory =>
        {
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            Guid generation = Guid.NewGuid();
            var draft = ApplicationPreferencePreviewCodec.Defaults() with
            {
                Theme = "Enterprise Light",
                Density = "Compact",
                AssessmentTimeoutSeconds = 77,
            };
            store.Save(draft, generation, Guid.Empty);
            Assert.Equal(draft, store.Load(generation));
            byte[] encrypted = File.ReadAllBytes(Path.Combine(directory, DataName));
            Assert.True(encrypted.Length > 55);
            Assert.Equal((byte)'H', encrypted[0]);
            Assert.Equal((byte)'P', encrypted[1]);
            Assert.Equal((byte)'F', encrypted[2]);
            Assert.True(encrypted.AsSpan().IndexOf(
                StrictUtf8.GetBytes("Enterprise Light")) < 0);
            Assert.Empty(Directory.EnumerateFiles(directory, "*.pending"));
        });
    }

    /// <summary>Verifies missing data is not silently converted to defaults or created.</summary>
    [Fact]
    public void MissingDataIsNotSilentlyConvertedToDefaultsOrCreated()
    {
        InScratch(directory =>
        {
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            Assert.Throws<FileNotFoundException>(() => store.Load(Guid.NewGuid()));
            Assert.False(File.Exists(Path.Combine(directory, DataName)));
        });
    }

    /// <summary>Verifies generation rotation requires authentic previous and rejects replay.</summary>
    [Fact]
    public void GenerationRotationRequiresAuthenticPreviousAndRejectsReplay()
    {
        InScratch(directory =>
        {
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            Guid first = Guid.NewGuid();
            Guid second = Guid.NewGuid();
            Guid stale = Guid.NewGuid();
            var draft = ApplicationPreferencePreviewCodec.Defaults();
            store.Save(draft, first, Guid.Empty);
            byte[] oldBlob = File.ReadAllBytes(Path.Combine(directory, DataName));
            Assert.Throws<InvalidDataException>(() => store.Save(draft, second, stale));
            Assert.Throws<ArgumentException>(() => store.Save(draft, second, Guid.Empty));
            Assert.Throws<InvalidDataException>(() => store.Save(draft, first, first));
            Assert.Equal(oldBlob, File.ReadAllBytes(Path.Combine(directory, DataName)));
            var newer = draft with { AssessmentTimeoutSeconds = 78, RememberLastPage = true };
            store.Save(newer, second, first);
            Assert.Equal(newer, store.Load(second));
            Assert.Throws<InvalidDataException>(() => store.Load(first));
            Assert.Empty(Directory.EnumerateFiles(directory, "*.pending"));

            // An attacker with ability to restore old disk data cannot trick a caller that
            // independently knows the latest trusted generation, but generation custody
            // itself is intentionally NOT provided by this isolated fixture.
            File.WriteAllBytes(Path.Combine(directory, DataName), oldBlob);
            Assert.Throws<InvalidDataException>(() => store.Load(second));
        });
    }

    /// <summary>Verifies envelope tampering is rejected rather than silently defaulted.</summary>
    /// <param name="offset">Input used by this test contract.</param>
    [Theory]
    [InlineData(4)]
    [InlineData(39)]
    [InlineData(60)]
    [InlineData(95)]
    public void EnvelopeTamperingIsRejectedRatherThanSilentlyDefaulted(int offset)
    {
        InScratch(directory =>
        {
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            Guid generation = Guid.NewGuid();
            store.Save(ApplicationPreferencePreviewCodec.Defaults(), generation, Guid.Empty);
            string target = Path.Combine(directory, DataName);
            byte[] content = File.ReadAllBytes(target);
            Assert.True(content.Length > offset);
            content[offset] ^= 1;
            File.WriteAllBytes(target, content);
            Exception? error = Record.Exception(() => store.Load(generation));
            Assert.NotNull(error);
            Assert.True(
                error is CryptographicException or InvalidDataException,
                error.GetType().FullName);
        });
    }

    /// <summary>Verifies write ahead interruption leaves verified previous generation unchanged.</summary>
    [Fact]
    public void WriteAheadInterruptionLeavesVerifiedPreviousGenerationUnchanged()
    {
        InScratch(directory =>
        {
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            var original = ApplicationPreferencePreviewCodec.Defaults();
            Guid first = Guid.NewGuid();
            Guid next = Guid.NewGuid();
            store.Save(original, first, Guid.Empty);
            byte[] previous = File.ReadAllBytes(Path.Combine(directory, DataName));
            Assert.Throws<IOException>(() => store.Save(
                original with { AssessmentTimeoutSeconds = 65 },
                next,
                first,
                () => throw new IOException("injected scratch-only fault")));
            Assert.Equal(previous, File.ReadAllBytes(Path.Combine(directory, DataName)));
            Assert.Equal(original, store.Load(first));
            Assert.Empty(Directory.EnumerateFiles(directory, "*.pending"));
        });
    }

    /// <summary>Verifies exclusive cross process compatible file lock rejects second writer.</summary>
    [Fact]
    public void ExclusiveCrossProcessCompatibleFileLockRejectsSecondWriter()
    {
        InScratch(directory =>
        {
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            Guid first = Guid.NewGuid();
            var draft = ApplicationPreferencePreviewCodec.Defaults();
            store.Save(draft, first, Guid.Empty);
            using (
                var held = new FileStream(
                    Path.Combine(directory, GateName),
                    FileMode.Open,
                    FileAccess.ReadWrite,
                    FileShare.None))
            {
                Assert.Throws<IOException>(() => store.Save(draft, Guid.NewGuid(), first));
                Assert.Throws<IOException>(() => store.Load(first));
            }

            Assert.Equal(draft, store.Load(first));
        });
    }

    /// <summary>Verifies tampered prior generation cannot be overwritten as if it were valid.</summary>
    [Fact]
    public void TamperedPriorGenerationCannotBeOverwrittenAsIfItWereValid()
    {
        InScratch(directory =>
        {
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            Guid first = Guid.NewGuid();
            store.Save(ApplicationPreferencePreviewCodec.Defaults(), first, Guid.Empty);
            string target = Path.Combine(directory, DataName);
            byte[] corrupt = File.ReadAllBytes(target);
            corrupt[^1] ^= 1;
            File.WriteAllBytes(target, corrupt);
            Assert.ThrowsAny<Exception>(() =>
                store.Save(ApplicationPreferencePreviewCodec.Defaults(), Guid.NewGuid(), first));
            Assert.Equal(corrupt, File.ReadAllBytes(target));
            Assert.Empty(Directory.EnumerateFiles(directory, "*.pending"));
        });
    }

    /// <summary>Verifies missing or unapproved roots never create user profile preferences.</summary>
    [Fact]
    public void MissingOrUnapprovedRootsNeverCreateUserProfilePreferences()
    {
        string absent = Path.Combine(
            AppContext.BaseDirectory,
            "NativeProtectedPreferenceScratch",
            Guid.NewGuid().ToString("N"));
        Assert.Throws<InvalidDataException>(() => new IsolatedProtectedPreferenceDraftStore(absent));
        Assert.False(Directory.Exists(absent));
        Assert.Throws<InvalidDataException>(() =>
            new IsolatedProtectedPreferenceDraftStore(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)));
        Assert.Throws<InvalidDataException>(() => new IsolatedProtectedPreferenceDraftStore("relative"));
        Assert.Throws<InvalidDataException>(() => new IsolatedProtectedPreferenceDraftStore(
            Path.Combine(AppContext.BaseDirectory, "other-disposable-" + Guid.NewGuid().ToString("N"))));
    }

    /// <summary>Verifies nonempty generation and valid draft required before touching disk.</summary>
    [Fact]
    public void NonemptyGenerationAndValidDraftRequiredBeforeTouchingDisk()
    {
        InScratch(directory =>
        {
            var store = new IsolatedProtectedPreferenceDraftStore(directory);
            Assert.Throws<ArgumentException>(() => store.Load(Guid.Empty));
            Assert.Throws<ArgumentException>(() =>
                store.Save(ApplicationPreferencePreviewCodec.Defaults(), Guid.Empty, Guid.Empty));
            Assert.Throws<InvalidDataException>(() =>
                store.Save(
                    ApplicationPreferencePreviewCodec.Defaults() with
                    {
                        NotificationsEnabled = true,
                    },
                    Guid.NewGuid(),
                    Guid.Empty));
            Assert.False(File.Exists(Path.Combine(directory, DataName)));
        });
    }

    private static void InScratch(Action<string> action)
    {
        string root = Path.Combine(AppContext.BaseDirectory, "NativeProtectedPreferenceScratch");
        string folder = Path.Combine(root, Guid.NewGuid().ToString("N"));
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
