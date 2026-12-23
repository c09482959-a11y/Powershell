// <copyright file="ReadOnlyMicrosoftBaselineZipContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Xunit;

/// <summary>Original-format ZIP paths are parsed only into unapproved, read-only evidence.</summary>
public sealed class ReadOnlyMicrosoftBaselineZipContracts
{
    /// <summary>Verifies actual registry and inf zip sources retain full gpo provenance without authority.</summary>
    [Fact]
    public void ActualRegistryAndInfZipSourcesRetainFullGpoProvenanceWithoutAuthority()
    {
        string basepath = "Microsoft Win11 v26H2/GPOs/{11111111-1111-1111-1111-111111111111}/DomainSysvol/GPO/Machine/";
        byte[] file = Build([
            (basepath + "registry.pol", Pol()),
            (basepath + "microsoft/windows nt/SecEdit/GptTmpl.inf",
                Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes("[System Access]\r\nMinimumPasswordLength=14\r\n")).ToArray()),
            ("Microsoft Win11 v26H2/Documentation/readme.txt", Encoding.UTF8.GetBytes("Metadata only")),
        ]);
        MicrosoftBaselineZipPreview result = Parse(file);
        Assert.Equal(2, result.Sources.Count);
        Assert.Equal("Registry.pol", result.Sources[0].Format);
        Assert.Equal("SecurityInf", result.Sources[1].Format);
        Assert.All(result.Sources, source => Assert.Equal("ParsedUnapproved", source.Disposition));
        Assert.All(result.Sources, source => Assert.Equal("Computer", source.Scope));
        Assert.All(result.Sources, source => Assert.True(source.ParsedRecords >= 1));
        Assert.Equal(1, result.UnclassifiedEntries);
        Assert.False(result.MayApply);
        Assert.False(result.SourceIndependentlyVerified);
        Assert.False(result.EffectiveHostComplianceMeasured);
    }

    /// <summary>Verifies wrong archive hash is rejected before any source admission.</summary>
    [Fact]
    public void WrongArchiveHashIsRejectedBeforeAnySourceAdmission()
    {
        byte[] bytes = Build([("A/GPOs/{11111111-1111-1111-1111-111111111111}/DomainSysvol/GPO/Machine/registry.pol", Pol())]);
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftBaselineZipPreview.Inspect(bytes, new string('0', 64)));
    }

    /// <summary>Verifies archive path traversal or backslash fails closed.</summary>
    /// <param name="name">Input used by this test contract.</param>
    [Theory]
    [InlineData("../bad/registry.pol")]
    [InlineData("/absolute/source.pol")]
    [InlineData("A/../../bad.pol")]
    [InlineData("A\\GPOs\\fake.pol")]
    public void ArchivePathTraversalOrBackslashFailsClosed(string name)
    {
        byte[] bytes = Build([(name, Pol())]);
        Assert.Throws<InvalidDataException>(() => Parse(bytes));
    }

    /// <summary>Verifies duplicate case insensitive source path is rejected.</summary>
    [Fact]
    public void DuplicateCaseInsensitiveSourcePathIsRejected()
    {
        string name = "A/GPOs/{11111111-1111-1111-1111-111111111111}/DomainSysvol/GPO/Machine/registry.pol";
        byte[] bytes = Build([(name, Pol()), (name.ToUpperInvariant(), Pol())]);
        Assert.Throws<InvalidDataException>(() => Parse(bytes));
    }

    /// <summary>Verifies inflated oversized registry source is rejected without extraction.</summary>
    [Fact]
    public void InflatedOversizedRegistrySourceIsRejectedWithoutExtraction()
    {
        string name = "A/GPOs/{11111111-1111-1111-1111-111111111111}/DomainSysvol/GPO/Machine/registry.pol";
        byte[] bytes = Build([(name, new byte[2_000_001])]);
        Assert.Throws<InvalidDataException>(() => Parse(bytes));
    }

    /// <summary>Verifies unsupported source format remains explicit and cannot authorize policy.</summary>
    [Fact]
    public void UnsupportedSourceFormatRemainsExplicitAndCannotAuthorizePolicy()
    {
        string name = "A/GPOs/{11111111-1111-1111-1111-111111111111}/DomainSysvol/GPO/Machine/registry.pol";
        MicrosoftBaselineZipPreview preview = Parse(Build([(name, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 })]));
        MicrosoftBaselineZipSource candidate = Assert.Single(preview.Sources);
        Assert.Equal("UnsupportedSourceFormat", candidate.Disposition);
        Assert.False(preview.MayApply);
        Assert.False(preview.SourceIndependentlyVerified);
    }

    /// <summary>Verifies no recognized gpo policy cannot be mistaken for complete baseline.</summary>
    [Fact]
    public void NoRecognizedGpoPolicyCannotBeMistakenForCompleteBaseline()
    {
        byte[] bytes = Build([("A/Docs/readme.txt", Encoding.UTF8.GetBytes("Not GPO"))]);
        Assert.Throws<InvalidDataException>(() => Parse(bytes));
    }

    private static MicrosoftBaselineZipPreview Parse(byte[] bytes) =>
        ReadOnlyMicrosoftBaselineZipPreview.Inspect(bytes, Convert.ToHexStringLower(SHA256.HashData(bytes)));

    private static byte[] Build((string Name, byte[] Data)[] files)
    {
        using var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach ((string name, byte[] data) in files)
            {
                using Stream writer = zip.CreateEntry(name, CompressionLevel.Optimal).Open();
                writer.Write(data);
            }
        }

        return stream.ToArray();
    }

    private static byte[] Pol()
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.Unicode, leaveOpen: true);
        writer.Write(new byte[] { 0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0 });
        writer.Write((ushort)'[');
        writer.Write(Encoding.Unicode.GetBytes(@"SOFTWARE\Vendor\Policy"));
        writer.Write((ushort)0);
        writer.Write((ushort)';');
        writer.Write(Encoding.Unicode.GetBytes("Setting"));
        writer.Write((ushort)0);
        writer.Write((ushort)';');
        writer.Write(4U);
        writer.Write((ushort)';');
        writer.Write(4U);
        writer.Write((ushort)';');
        writer.Write(1U);
        writer.Write((ushort)']');
        return stream.ToArray();
    }
}
