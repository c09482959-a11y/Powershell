// <copyright file="ReadOnlyMicrosoftAuditCsvBytesContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Copied audit CSV byte decoding preserves source identity and never writes policy.</summary>
public sealed class ReadOnlyMicrosoftAuditCsvBytesContracts
{
    private const string Csv = "Machine Name,Policy Target,Subcategory,Subcategory GUID," +
        "Inclusion Setting,Exclusion Setting,Setting Value\r\n" +
        ",System,Audit sample,{11111111-1111-4111-8111-111111111111},Success,,1\r\n";

    /// <summary>Verifies utf 8 without bom retains source evidence and no apply authority.</summary>
    [Fact]
    public void Utf8WithoutBomRetainsSourceEvidenceAndNoApplyAuthority()
    {
        MicrosoftGpoAuditPreview result =
            ReadOnlyMicrosoftAuditCsvBytes.Parse(Encoding.UTF8.GetBytes(Csv));
        Assert.Single(result.Records);
        Assert.False(result.MayApply);
        Assert.False(result.SourceIndependentlyVerified);
    }

    /// <summary>Verifies utf 8 bom is accepted without including bom in csv header.</summary>
    [Fact]
    public void Utf8BomIsAcceptedWithoutIncludingBomInCsvHeader()
    {
        byte[] source = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(Csv)];
        Assert.Single(ReadOnlyMicrosoftAuditCsvBytes.Parse(source).Records);
    }

    /// <summary>Verifies utf 16 little endian bom is accepted only as copied source.</summary>
    [Fact]
    public void Utf16LittleEndianBomIsAcceptedOnlyAsCopiedSource()
    {
        byte[] source = [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(Csv)];
        var candidate = ReadOnlyMicrosoftAuditCsvBytes.Parse(source);
        Assert.Single(candidate.Records);
        Assert.False(candidate.MayApply);
    }

    /// <summary>Verifies utf 16 big endian bom is accepted as source only.</summary>
    [Fact]
    public void Utf16BigEndianBomIsAcceptedAsSourceOnly()
    {
        byte[] source = [0xFE, 0xFF, .. Encoding.BigEndianUnicode.GetBytes(Csv)];
        Assert.Single(ReadOnlyMicrosoftAuditCsvBytes.Parse(source).Records);
    }

    /// <summary>Verifies malformed utf 8 never replaces unknown bytes.</summary>
    [Fact]
    public void MalformedUtf8NeverReplacesUnknownBytes()
    {
        byte[] source = [0xC3, 0x28, .. Encoding.UTF8.GetBytes(Csv)];
        Assert.Throws<DecoderFallbackException>(() => ReadOnlyMicrosoftAuditCsvBytes.Parse(source));
    }

    /// <summary>Verifies embedded null and overlarge copied csv are rejected.</summary>
    [Fact]
    public void EmbeddedNullAndOverlargeCopiedCsvAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyMicrosoftAuditCsvBytes.Parse(Encoding.UTF8.GetBytes(Csv + '\0')));
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyMicrosoftAuditCsvBytes.Parse(new byte[750001]));
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyMicrosoftAuditCsvBytes.Parse(ReadOnlyMemory<byte>.Empty));
    }

    /// <summary>Verifies wrong header cannot be promoted to official csv.</summary>
    [Fact]
    public void WrongHeaderCannotBePromotedToOfficialCsv()
    {
        byte[] data = Encoding.UTF8.GetBytes(Csv.Replace(
            "Policy Target", "Live Host", StringComparison.Ordinal));
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftAuditCsvBytes.Parse(data));
    }
}
