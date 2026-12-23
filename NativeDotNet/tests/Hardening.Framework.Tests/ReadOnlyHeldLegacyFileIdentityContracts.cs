// <copyright file="ReadOnlyHeldLegacyFileIdentityContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>
/// Real Windows file-handle identity tests limited to disposable build-output legacy fixtures.
/// The positive path does not qualify production user identity, ACL or ancestor-chain custody.
/// </summary>
public sealed class ReadOnlyHeldLegacyFileIdentityContracts
{
    /// <summary>Verifies held ordinary source returns exact stable identity across read operations.</summary>
    [Fact]
    public void HeldOrdinarySourceReturnsExactStableIdentityAcrossReadOperations()
    {
        InScratch((folder, path) =>
        {
            File.WriteAllText(path, "Synthetic legacy source — no user preferences.", System.Text.Encoding.UTF8);
            byte[] original = File.ReadAllBytes(path);
            using var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            OpenedFileInspection first = ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(source, path);
            Assert.True(first.Accepted, first.Reason);
            Assert.NotNull(first.Identity);
            Assert.Equal(Path.GetFullPath(path), first.Identity.CanonicalPath);
            byte[] consumed = new byte[(int)source.Length];
            source.ReadExactly(consumed);
            Assert.Equal(original, consumed);
            OpenedFileInspection second = ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(source, path);
            Assert.True(second.Accepted, second.Reason);
            Assert.NotNull(second.Identity);
            Assert.True(ReadOnlyOpenedFileIdentity.SameFileObject(first.Identity, second.Identity));
            ReadOnlyHeldLegacyFileIdentity.RequireContinuousIdentity(source, path, first);
            Assert.Equal(original, File.ReadAllBytes(path));
            Assert.Single(Directory.EnumerateFiles(folder));
        });
    }

    /// <summary>Verifies different expected source path is rejected even if an open file handle is readable.</summary>
    [Fact]
    public void DifferentExpectedSourcePathIsRejectedEvenIfAnOpenFileHandleIsReadable()
    {
        InScratch((folder, path) =>
        {
            File.WriteAllText(path, "A synthetic file.");
            string other = Path.Combine(folder, "different-test-only-legacy.json");
            File.WriteAllText(other, "A different synthetic file.");
            using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            OpenedFileInspection mismatched =
                ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(held, other);
            Assert.False(mismatched.Accepted);
            OpenedFileInspection matching =
                ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(held, path);
            Assert.True(matching.Accepted, matching.Reason);
            Assert.Equal(2, Directory.EnumerateFiles(folder).Count());
        });
    }

    /// <summary>Verifies invalid or device expected paths cannot be admitted.</summary>
    /// <param name="invalid">Input used by this test contract.</param>
    [Theory]
    [InlineData("")]
    [InlineData("relative.json")]
    [InlineData(@"\\server\share\application-preferences.json")]
    [InlineData(@"\\?\C:\Users\Synthetic\application-preferences.json")]
    [InlineData(@"C:\Synthetic\application-preferences.json:alt")]
    public void InvalidOrDeviceExpectedPathsCannotBeAdmitted(string invalid)
    {
        InScratch((_, path) =>
        {
            File.WriteAllText(path, "Synthetic fixture");
            using var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            Assert.False(ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(source, invalid).Accepted);
        });
    }

    /// <summary>Verifies borrowed handle must not be closed by identity inspection.</summary>
    [Fact]
    public void BorrowedHandleMustNotBeClosedByIdentityInspection()
    {
        InScratch((_, path) =>
        {
            File.WriteAllText(path, "Synthetic ordinary file");
            using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            Assert.True(ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(held, path).Accepted);
            Assert.True(held.CanRead);
            Assert.True(ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(held, path).Accepted);
        });
    }

    /// <summary>Verifies unrelated prior identity cannot be accepted as same held source.</summary>
    [Fact]
    public void UnrelatedPriorIdentityCannotBeAcceptedAsSameHeldSource()
    {
        InScratch((folder, path) =>
        {
            File.WriteAllText(path, "Actual held source");
            string another = Path.Combine(folder, "unrelated-legacy.json");
            File.WriteAllText(another, "Independent source");
            using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            OpenedFileInspection admitted =
                ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(held, path);
            Assert.True(admitted.Accepted, admitted.Reason);
            OpenedFileInspection different =
                ReadOnlyOpenedFileIdentity.InspectExistingFile(another);
            Assert.True(different.Accepted, different.Reason);
            Assert.Throws<InvalidDataException>(() =>
                ReadOnlyHeldLegacyFileIdentity.RequireContinuousIdentity(held, path, different));
            ReadOnlyHeldLegacyFileIdentity.RequireContinuousIdentity(held, path, admitted);
        });
    }

    /// <summary>Verifies stream can no longer be admitted after its caller closes it.</summary>
    [Fact]
    public void StreamCanNoLongerBeAdmittedAfterItsCallerClosesIt()
    {
        InScratch((_, path) =>
        {
            File.WriteAllText(path, "Synthetic fixture");
            var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            stream.Dispose();
            Assert.False(ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(stream, path).Accepted);
        });
    }

    /// <summary>Verifies inspect does not create missing or additional files.</summary>
    [Fact]
    public void InspectDoesNotCreateMissingOrAdditionalFiles()
    {
        InScratch((folder, path) =>
        {
            File.WriteAllText(path, "Existing harmless input");
            string missing = Path.Combine(folder, "missing.json");
            using var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            Assert.False(ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(source, missing).Accepted);
            Assert.False(File.Exists(missing));
            Assert.Single(Directory.EnumerateFiles(folder));
        });
    }

    private static void InScratch(Action<string, string> action)
    {
        string folder = Path.Combine(
            AppContext.BaseDirectory,
            "held-legacy-identity-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            action(folder, Path.Combine(folder, "application-preferences.json"));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
