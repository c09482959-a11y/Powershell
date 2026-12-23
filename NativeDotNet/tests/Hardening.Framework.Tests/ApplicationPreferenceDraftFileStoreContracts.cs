// <copyright file="ApplicationPreferenceDraftFileStoreContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Isolated storage tests never use real user settings or security policy paths.</summary>
public sealed class ApplicationPreferenceDraftFileStoreContracts
{
    /// <summary>Absent preference data yields safe defaults without changing Windows settings.</summary>
    [Fact]
    public void MissingSettingsAreSafeDefaults()
    {
        InScratch(directory =>
        {
            var store = new ApplicationPreferenceDraftFileStore(directory);
            Assert.Equal(ApplicationPreferencePreviewCodec.Defaults(), store.Load());
            Assert.False(File.Exists(Path.Combine(directory, "application-preferences.json")));
        });
    }

    /// <summary>A safe validated application draft survives a complete bounded write/read cycle.</summary>
    [Fact]
    public void WritesAndReadsOnlyTypedSafeDraft()
    {
        InScratch(directory =>
        {
            var expected = ApplicationPreferencePreviewCodec.Defaults() with
            {
                Theme = "Enterprise Light",
                Density = "Compact",
                AssessmentTimeoutSeconds = 65,
            };
            var store = new ApplicationPreferenceDraftFileStore(directory);
            store.Save(expected);
            Assert.Equal(expected, store.Load());
            Assert.Single(Directory.GetFiles(directory, "*.json"));
        });
    }

    /// <summary>Replacing an existing preference document keeps only the most recent valid draft.</summary>
    [Fact]
    public void ReplacesPreferencesWithoutPendingResidue()
    {
        InScratch(directory =>
        {
            var store = new ApplicationPreferenceDraftFileStore(directory);
            store.Save(ApplicationPreferencePreviewCodec.Defaults());
            var newer = ApplicationPreferencePreviewCodec.Defaults() with
            {
                AssessmentTimeoutSeconds = 80,
                RememberLastPage = true,
            };
            store.Save(newer);
            Assert.Equal(newer, store.Load());
            Assert.Empty(Directory.GetFiles(directory, "*.pending"));
        });
    }

    /// <summary>A malformed persisted file cannot silently revert to defaults.</summary>
    /// <param name="corrupt">Test input for the documented contract.</param>
    [Theory]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("not-json")]
    [InlineData("{\"schemaVersion\":2}")]
    public void MalformedPreferencesAreRejected(string corrupt)
    {
        InScratch(directory =>
        {
            File.WriteAllText(Path.Combine(directory, "application-preferences.json"), corrupt);
            var store = new ApplicationPreferenceDraftFileStore(directory);
            Assert.Throws<InvalidDataException>(() => store.Load());
        });
    }

    /// <summary>Oversized files never reach the JSON parser.</summary>
    [Fact]
    public void OversizedPreferencesFailClosed()
    {
        InScratch(directory =>
        {
            File.WriteAllText(Path.Combine(directory, "application-preferences.json"), new string('x', 4097));
            Assert.Throws<InvalidDataException>(
                () => new ApplicationPreferenceDraftFileStore(directory).Load());
        });
    }

    /// <summary>Unqualified values are rejected before a file can be created or modified.</summary>
    [Fact]
    public void InvalidDraftCannotModifyPersistedValues()
    {
        InScratch(directory =>
        {
            var store = new ApplicationPreferenceDraftFileStore(directory);
            var original = ApplicationPreferencePreviewCodec.Defaults();
            store.Save(original);
            string path = Path.Combine(directory, "application-preferences.json");
            string old = File.ReadAllText(path);
            Assert.Throws<InvalidDataException>(() => store.Save(original with
            {
                NotificationsEnabled = true,
            }));
            Assert.Equal(old, File.ReadAllText(path));
            Assert.Equal(original, store.Load());
        });
    }

    /// <summary>Lock contention must fail closed without overwriting the previous preference.</summary>
    [Fact]
    public void ExclusiveWriterLockPreventsConcurrentWrite()
    {
        InScratch(directory =>
        {
            var store = new ApplicationPreferenceDraftFileStore(directory);
            var initial = ApplicationPreferencePreviewCodec.Defaults();
            store.Save(initial);
            using (var competing = new FileStream(
                Path.Combine(directory, ".application-preferences.lock"),
                FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.None))
            {
                Assert.Throws<IOException>(() => store.Save(initial with
                {
                    AssessmentTimeoutSeconds = 40,
                }));
            }

            Assert.Equal(initial, store.Load());
        });
    }

    /// <summary>Absent, relative and volume-root inputs never create storage directories.</summary>
    [Fact]
    public void UnqualifiedStorageRootsAreRejected()
    {
        Assert.Throws<InvalidDataException>(() => new ApplicationPreferenceDraftFileStore("relative"));
        string missing = Path.Combine(AppContext.BaseDirectory, "missing-" + Guid.NewGuid().ToString("N"));
        Assert.Throws<InvalidDataException>(() => new ApplicationPreferenceDraftFileStore(missing));
        Assert.False(Directory.Exists(missing));
    }

    /// <summary>Support code uses only disposable build-output scratch, never user profile configuration.</summary>
    private static void InScratch(Action<string> action)
    {
        string root = Path.Combine(
            AppContext.BaseDirectory,
            "NativePreferenceStorageTests",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            action(root);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
