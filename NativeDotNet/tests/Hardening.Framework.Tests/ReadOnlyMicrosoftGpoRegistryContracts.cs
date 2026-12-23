// <copyright file="ReadOnlyMicrosoftGpoRegistryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Exact source-format Microsoft GPO parsing never authenticates source or authorizes application.</summary>
public sealed class ReadOnlyMicrosoftGpoRegistryContracts
{
    /// <summary>The catalog's exact first DWORD can only become an unapproved typed candidate.</summary>
    [Fact]
    public void ExactAdmittedCatalogDwordRemainsNonAuthorizing()
    {
        CatalogEntry original = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal));
        MicrosoftGpoRegistryPreview preview = ReadOnlyMicrosoftGpoRegistryPreview.Parse(
            Build((original.Key, original.Name, 4U, BitConverter.GetBytes(original.RegistryDword))), "Computer");
        MicrosoftGpoRegistryCandidate item = Assert.Single(preview.Records);
        Assert.Equal("R001", item.LocalId);
        Assert.Equal("ExactTypedCandidate", item.Disposition);
        Assert.Equal("DWORD:1", item.SourceValue);
        Assert.False(preview.MayApply);
        Assert.False(preview.SourceIndependentlyVerified);
    }

    /// <summary>Same key and value name with different desired source value stays an explicit conflict.</summary>
    [Fact]
    public void DifferentDesiredDwordIsNotAnApproval()
    {
        CatalogEntry original = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal));
        var preview = ReadOnlyMicrosoftGpoRegistryPreview.Parse(
            Build((original.Key, original.Name, 4U, BitConverter.GetBytes(0U))), "Computer");
        Assert.Equal("DesiredValueMismatch", Assert.Single(preview.Records).Disposition);
        Assert.False(preview.MayApply);
    }

    /// <summary>Unknown official source records remain visible, not silently dropped.</summary>
    [Fact]
    public void SourceIdentityOutsideCatalogRemainsUnmapped()
    {
        var preview = ReadOnlyMicrosoftGpoRegistryPreview.Parse(
            Build((@"SOFTWARE\Vendor\Policy", "Mystery", 4U, BitConverter.GetBytes(1U))), "Computer");
        Assert.Equal("Unmapped", Assert.Single(preview.Records).Disposition);
    }

    /// <summary>Both instances of a duplicate policy value remain explicitly ambiguous.</summary>
    [Fact]
    public void DuplicatedSourceRecordsAreNeverTrustedCandidates()
    {
        CatalogEntry original = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal));
        var record = (original.Key, original.Name, 4U, BitConverter.GetBytes(1U));
        var preview = ReadOnlyMicrosoftGpoRegistryPreview.Parse(Build(record, record), "Computer");
        Assert.Equal(2, preview.Records.Count);
        Assert.All(preview.Records, r => Assert.Equal("DuplicateSourceIdentity", r.Disposition));
        Assert.False(preview.MayApply);
    }

    /// <summary>Source path's User scope cannot silently substitute the Computer policy.</summary>
    [Fact]
    public void CrossScopeSourceCannotBecomeComputerCatalogMatch()
    {
        CatalogEntry original = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal));
        var preview = ReadOnlyMicrosoftGpoRegistryPreview.Parse(
            Build((original.Key, original.Name, 4U, BitConverter.GetBytes(1U))), "User");
        Assert.Equal("Unmapped", Assert.Single(preview.Records).Disposition);
    }

    /// <summary>Unsupported GPO delete directives never become positive rule matches.</summary>
    [Fact]
    public void UnqualifiedDeletionDirectiveRemainsExplicit()
    {
        var preview = ReadOnlyMicrosoftGpoRegistryPreview.Parse(
            Build((@"SOFTWARE\Vendor", "**del.Unknown", 0U, [])), "Computer");
        Assert.Equal("UnsupportedDirective", Assert.Single(preview.Records).Disposition);
    }

    /// <summary>Malicious or accidental file signature changes fail closed.</summary>
    [Fact]
    public void MalformedMicrosoftPolHeaderIsRejected()
    {
        var data = Build((@"SOFTWARE\Vendor", "Test", 4U, BitConverter.GetBytes(1U)));
        data[0] = 0;
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoRegistryPreview.Parse(data, "Computer"));
    }

    /// <summary>A caller must carry the actual GPO scope, not infer one from the catalog.</summary>
    [Fact]
    public void UnrecognizedSourceScopeIsRejected()
    {
        var data = Build((@"SOFTWARE\Vendor", "Test", 4U, BitConverter.GetBytes(1U)));
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoRegistryPreview.Parse(data, "Machine"));
    }

    /// <summary>Source bytes are not mutated by the bounded parser.</summary>
    [Fact]
    public void SourceBytesAreNeverModified()
    {
        var data = Build((@"SOFTWARE\Vendor", "Test", 4U, BitConverter.GetBytes(1U)));
        var original = (byte[])data.Clone();
        _ = ReadOnlyMicrosoftGpoRegistryPreview.Parse(data, "Computer");
        Assert.Equal(original, data);
    }

    private static byte[] Build(params (string Key, string Name, uint Type, byte[] Payload)[] records)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.Unicode, leaveOpen: true);
        writer.Write(new byte[] { 0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0 });
        foreach (var row in records)
        {
            writer.Write((ushort)'[');
            writer.Write(Encoding.Unicode.GetBytes(row.Key));
            writer.Write((ushort)0);
            writer.Write((ushort)';');
            writer.Write(Encoding.Unicode.GetBytes(row.Name));
            writer.Write((ushort)0);
            writer.Write((ushort)';');
            writer.Write(row.Type);
            writer.Write((ushort)';');
            writer.Write((uint)row.Payload.Length);
            writer.Write((ushort)';');
            writer.Write(row.Payload);
            writer.Write((ushort)']');
        }

        return stream.ToArray();
    }
}
