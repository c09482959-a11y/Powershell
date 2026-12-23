// <copyright file="ReadOnlyOpenedFileIdentityContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Disposable scratch files and pure metadata checks; never user preferences or Windows policy.</summary>
public sealed class ReadOnlyOpenedFileIdentityContracts
{
    /// <summary>Verifies pure handle metadata rejects reparse directories and hardlinks.</summary>
    /// <param name="attributes">The attributes input provided to PureHandleMetadataRejectsReparseDirectoriesAndHardlinks for isolated contract validation.</param>
    /// <param name="links">The links input provided to PureHandleMetadataRejectsReparseDirectoriesAndHardlinks for isolated contract validation.</param>
    /// <param name="accepted">The accepted input provided to PureHandleMetadataRejectsReparseDirectoriesAndHardlinks for isolated contract validation.</param>
    [Theory]
    [InlineData(0u, 1u, true)]
    [InlineData(0x00000020u, 1u, true)]
    [InlineData(0x00000010u, 1u, false)]
    [InlineData(0x00000400u, 1u, false)]
    [InlineData(0x00000020u, 0u, false)]
    [InlineData(0x00000020u, 2u, false)]
    [InlineData(0x00000020u, uint.MaxValue, false)]
    public void PureHandleMetadataRejectsReparseDirectoriesAndHardlinks(
        uint attributes, uint links, bool accepted)
    {
        Assert.Equal(accepted, ReadOnlyOpenedFileIdentity.EvaluateMetadata(attributes, links).Accepted);
    }

    /// <summary>Verifies same object uses volume and file index rather than path.</summary>
    [Fact]
    public void SameObjectUsesVolumeAndFileIndexRatherThanPath()
    {
        var one = new OpenedFileIdentity(1, 21, @"C:\test\one.txt");
        var two = new OpenedFileIdentity(1, 21, @"C:\test\rename.txt");
        var otherVolume = new OpenedFileIdentity(2, 21, @"C:\test\one.txt");
        var otherFile = new OpenedFileIdentity(1, 22, @"C:\test\one.txt");
        Assert.True(ReadOnlyOpenedFileIdentity.SameFileObject(one, two));
        Assert.False(ReadOnlyOpenedFileIdentity.SameFileObject(one, otherVolume));
        Assert.False(ReadOnlyOpenedFileIdentity.SameFileObject(one, otherFile));
    }

    /// <summary>Verifies unqualified paths fail without opening or writing.</summary>
    /// <param name="candidate">Input used by this test contract.</param>
    [Theory]
    [InlineData("")]
    [InlineData("relative.file")]
    [InlineData(@"\\server\share\file")]
    [InlineData(@"\\?\C:\Windows\test.file")]
    [InlineData(@"\\.\C:\Windows\test.file")]
    public void UnqualifiedPathsFailWithoutOpeningOrWriting(string candidate)
    {
        Assert.False(ReadOnlyOpenedFileIdentity.InspectExistingFile(candidate).Accepted);
    }

    /// <summary>Verifies missing file is never created.</summary>
    [Fact]
    public void MissingFileIsNeverCreated()
    {
        string missing = Path.Combine(
            AppContext.BaseDirectory,
            "read-only-probe-missing-" + Guid.NewGuid().ToString("N"));
        Assert.False(ReadOnlyOpenedFileIdentity.InspectExistingFile(missing).Accepted);
        Assert.False(File.Exists(missing));
    }

    /// <summary>Verifies actual scratch file identity is stable and read only.</summary>
    [Fact]
    public void ActualScratchFileIdentityIsStableAndReadOnly()
    {
        string root = Path.Combine(
            AppContext.BaseDirectory,
            "read-only-handle-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            string file = Path.Combine(root, "synthetic-test-only.txt");
            File.WriteAllText(file, "Synthetic fixture; never real preferences.");
            OpenedFileInspection first = ReadOnlyOpenedFileIdentity.InspectExistingFile(file);
            OpenedFileInspection second = ReadOnlyOpenedFileIdentity.InspectExistingFile(file);
            Assert.True(first.Accepted, first.Reason);
            Assert.True(second.Accepted, second.Reason);
            Assert.NotNull(first.Identity);
            Assert.NotNull(second.Identity);
            Assert.True(ReadOnlyOpenedFileIdentity.SameFileObject(first.Identity, second.Identity));
            Assert.Contains("not preference write authorization", first.Reason, StringComparison.Ordinal);
            Assert.Equal("Synthetic fixture; never real preferences.", File.ReadAllText(file));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    /// <summary>Verifies a file replacement at the same path is different filesystem object.</summary>
    [Fact]
    public void AFileReplacementAtTheSamePathIsDifferentFilesystemObject()
    {
        string root = Path.Combine(
            AppContext.BaseDirectory,
            "read-only-replacement-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            string source = Path.Combine(root, "fixture.txt");
            string retained = Path.Combine(root, "retained.txt");
            File.WriteAllText(source, "Original synthetic object");
            OpenedFileInspection before = ReadOnlyOpenedFileIdentity.InspectExistingFile(source);
            Assert.True(before.Accepted, before.Reason);
            File.Move(source, retained);
            File.WriteAllText(source, "New synthetic object at identical path");
            OpenedFileInspection after = ReadOnlyOpenedFileIdentity.InspectExistingFile(source);
            Assert.True(after.Accepted, after.Reason);
            Assert.NotNull(before.Identity);
            Assert.NotNull(after.Identity);
            Assert.False(ReadOnlyOpenedFileIdentity.SameFileObject(before.Identity, after.Identity));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    /// <summary>Verifies directory cannot masquerade as file.</summary>
    [Fact]
    public void DirectoryCannotMasqueradeAsFile()
    {
        string root = Path.Combine(
            AppContext.BaseDirectory,
            "read-only-directory-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            Assert.False(ReadOnlyOpenedFileIdentity.InspectExistingFile(root).Accepted);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    /// <summary>Verifies alternate stream path is not admitted.</summary>
    [Fact]
    public void AlternateStreamPathIsNotAdmitted()
    {
        Assert.False(ReadOnlyOpenedFileIdentity.InspectExistingFile(
            @"C:\Users\Synthetic\AppData\Local\preferences.json:malicious").Accepted);
    }
}
