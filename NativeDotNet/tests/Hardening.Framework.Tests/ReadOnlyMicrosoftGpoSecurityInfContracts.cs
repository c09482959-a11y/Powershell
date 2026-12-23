// <copyright file="ReadOnlyMicrosoftGpoSecurityInfContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Mixed GptTmpl.inf assignments and service-setting tuples remain read-only and unapproved.</summary>
public sealed class ReadOnlyMicrosoftGpoSecurityInfContracts
{
    private static readonly CatalogEntry Security = Catalog.LoadEmbedded().First(x => string.Equals(x.Kind, "Security", StringComparison.Ordinal));

    /// <summary>Official source assignment with exact local security value stays a tentative candidate.</summary>
    [Fact]
    public void ExactSecuritySourceSettingIsOnlyTentative()
    {
        var preview = ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(Build(
            "[" + Security.Key + "]\r\n" + Security.Name + " = " + Security.Value + "\r\n"));
        var row = Assert.Single(preview.Records);
        Assert.Equal(Security.Id, row.LocalId);
        Assert.Equal("ExactValueCandidate", row.Disposition);
        Assert.False(preview.MayApply);
        Assert.False(preview.SourceIndependentlyVerified);
    }

    /// <summary>Same name with a conflicting source desired value cannot become approved policy.</summary>
    [Fact]
    public void DifferentSecurityDesiredValueIsExplicitMismatch()
    {
        string other = string.Equals(Security.Value, "0", StringComparison.Ordinal) ? "1" : "0";
        var preview = ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(Build(
            "[" + Security.Key + "]\r\n" + Security.Name + " = " + other + "\r\n"));
        Assert.Equal("DesiredValueMismatch", Assert.Single(preview.Records).Disposition);
    }

    /// <summary>Source records outside the original catalog remain present for review.</summary>
    [Fact]
    public void UnknownSecuritySourceSettingIsUnmapped()
    {
        var preview = ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(Build("[Custom]\r\nUnknown=1\r\n"));
        Assert.Equal("Unmapped", Assert.Single(preview.Records).Disposition);
    }

    /// <summary>Official service tuples are preserved, not misrepresented as executable service actions.</summary>
    [Fact]
    public void ServiceGeneralSettingTupleIsPreservedAsUnsupported()
    {
        var preview = ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(Build("[Service General Setting]\r\n\"XboxGipSvc\",4,\"\"\r\n"));
        var row = Assert.Single(preview.Records);
        Assert.Equal("XboxGipSvc", row.Name);
        Assert.Equal("ServiceTuple", row.RecordKind);
        Assert.Equal("UnsupportedServiceTuple", row.Disposition);
        Assert.False(preview.MayApply);
    }

    /// <summary>Duplicate source assignments do not silently choose the last value.</summary>
    [Fact]
    public void DuplicateSectionPolicyNameMarksBothRows()
    {
        var preview = ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(Build("[Custom]\r\nMode=1\r\nMode=2\r\n"));
        Assert.Equal(2, preview.Records.Count);
        Assert.All(preview.Records, x => Assert.Equal("DuplicateSourceIdentity", x.Disposition));
    }

    /// <summary>A service tuple is not valid outside the explicitly named source section.</summary>
    [Fact]
    public void ServiceTupleOutsideSectionIsRejected()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(
            Build("[System Access]\r\n\"XboxGipSvc\",4,\"\"\r\n")));
    }

    /// <summary>Incomplete service CSV cannot hide a privileged action.</summary>
    [Fact]
    public void TruncatedServiceTupleIsRejected()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(
            Build("[Service General Setting]\r\n\"XboxGipSvc\",4\r\n")));
    }

    /// <summary>Source encoding must be the bounded native Microsoft UTF-16-LE BOM format.</summary>
    [Fact]
    public void MissingUnicodeBomCannotBeImported()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(
            Encoding.UTF8.GetBytes("[System Access]\r\nMinimumPasswordLength=14\r\n")));
    }

    /// <summary>Malformed UTF-16 surrogate pairs cause a fatal source format rejection.</summary>
    [Fact]
    public void MalformedUtf16CannotBeImported()
    {
        byte[] source = Build("[System Access]\r\nMinimumPasswordLength=14\r\n");
        source[^4] = 0x00;
        source[^3] = 0xD8;
        Assert.Throws<DecoderFallbackException>(() => ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(source));
    }

    /// <summary>An oversized source file cannot exhaust the importer or change policies.</summary>
    [Fact]
    public void OversizedSecurityInfIsRejected()
    {
        byte[] bytes = new byte[2_000_002];
        bytes[0] = 255;
        bytes[1] = 254;
        Assert.Throws<InvalidDataException>(() => ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(bytes));
    }

    private static byte[] Build(string text) => [255, 254, .. Encoding.Unicode.GetBytes(text)];
}
