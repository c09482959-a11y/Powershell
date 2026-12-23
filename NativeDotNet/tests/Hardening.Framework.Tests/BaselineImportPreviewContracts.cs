// <copyright file="BaselineImportPreviewContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using Xunit;

/// <summary>Proves source-data admission cannot authorize a policy change or invent compliance.</summary>
public sealed class BaselineImportPreviewContracts
{
    private const string Hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// <summary>Admits a syntactically valid source candidate without granting enforcement.</summary>
    [Fact]
    public void ValidCandidateAlwaysRemainsUnapproved()
    {
        var preview = BaselinePreviewNormalizer.Parse(
            Build([Row("STIG-1", "R001", "Computer", "DWORD:1")], "STIG"));
        Assert.Equal("STIG", preview.Source);
        Assert.Equal("2026-offline-candidate", preview.Version);
        Assert.Equal(Hash, preview.ClaimedSourceSha256);
        Assert.Equal(1, preview.TentativeMatches);
        Assert.Equal(0, preview.Unmapped);
        Assert.Equal(0, preview.Conflicted);
        Assert.False(preview.SourceIndependentlyVerified);
        Assert.False(preview.MayApply);
        var record = Assert.Single(preview.Rules);
        Assert.Equal("STIG-1", record.RuleId);
        Assert.Equal("R001", record.LocalId);
        Assert.Equal("Computer", record.Scope);
        Assert.Equal("DWORD:1", record.DesiredValue);
        Assert.Equal("source-section/1", record.SourceReference);
        Assert.Equal("Tentative", record.Disposition);
    }

    /// <summary>Unknown references remain visible, never silently dropped.</summary>
    [Fact]
    public void UnknownSourceMappingsDoNotBecomeAuthorizations()
    {
        var preview = BaselinePreviewNormalizer.Parse(Build([
            Row("EX-1", null, "Computer", "DWORD:1"),
            Row("EX-2", "R999", "Computer", "DWORD:1"),
            Row("EX-3", "R001", "User", "DWORD:1"),
        ]));
        Assert.Equal(0, preview.TentativeMatches);
        Assert.Equal(3, preview.Unmapped);
        Assert.Equal(["Unmapped", "UnknownLocalId", "ScopeMismatch"], preview.Rules.Select(r => r.Disposition).ToArray());
    }

    /// <summary>Multiple imported rules targeting the same policy remain explicit conflicts.</summary>
    [Fact]
    public void DuplicateLocalMappingRemainsConflict()
    {
        var preview = BaselinePreviewNormalizer.Parse(Build([
            Row("EX-1", "R001", "Computer", "DWORD:1"),
            Row("EX-2", "R001", "Computer", "DWORD:0"),
        ]));
        Assert.Equal(2, preview.Conflicted);
        Assert.Equal(0, preview.TentativeMatches);
        Assert.All(preview.Rules, row => Assert.Equal("Conflict", row.Disposition));
    }

    /// <summary>Source-specific rule identities must be unique.</summary>
    [Fact]
    public void DuplicateSourceRuleIsRejected() =>
        Assert.Throws<InvalidDataException>(() => BaselinePreviewNormalizer.Parse(Build([
            Row("EX-1", "R001", "Computer", "DWORD:1"),
            Row("EX-1", "R002", "Computer", "DWORD:1"),
        ])));

    /// <summary>Unknown source claims cannot turn imported text into qualified evidence.</summary>
    /// <param name="source">An inadmissible source identifier.</param>
    [Theory]
    [InlineData("Unrecognized")]
    [InlineData("")]
    [InlineData("CIS ")]
    public void UnknownSourceIsRejected(string source)
    {
        var input = Build([Row("EX-1", "R001", "Computer", "DWORD:1")], source);
        Assert.Throws<InvalidDataException>(() => BaselinePreviewNormalizer.Parse(input));
    }

    /// <summary>Oversized JSON cannot exhaust the application on untrusted imports.</summary>
    [Fact]
    public void OversizedInputIsRejected() =>
        Assert.Throws<InvalidDataException>(() => BaselinePreviewNormalizer.Parse(new byte[2_000_001]));

    /// <summary>Malformed documents fail closed.</summary>
    [Fact]
    public void TruncatedDocumentIsRejected() =>
        Assert.Throws<InvalidDataException>(() => BaselinePreviewNormalizer.Parse("{\"rules\":"u8.ToArray()));

    /// <summary>Unknown root properties cannot alter the stable normalization contract.</summary>
    [Fact]
    public void UnknownPropertyIsRejected()
    {
        var bytes = Build([Row("EX-1", "R001", "Computer", "DWORD:1")]);
        var text = Encoding.UTF8.GetString(bytes).Replace("\"format\":", "\"authorizeApply\":true,\"format\":", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => BaselinePreviewNormalizer.Parse(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>Even plausible claimed source hashes require later independent verification.</summary>
    [Fact]
    public void InvalidSourceHashIsRejected()
    {
        var bytes = Build([Row("EX-1", "R001", "Computer", "DWORD:1")]);
        var text = Encoding.UTF8.GetString(bytes).Replace(Hash, new string('G', 64), StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => BaselinePreviewNormalizer.Parse(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>Unexpected row fields cannot smuggle authorization flags.</summary>
    [Fact]
    public void UnknownRowFieldIsRejected()
    {
        var bytes = Build([Row("EX-1", "R001", "Computer", "DWORD:1")]);
        var text = Encoding.UTF8.GetString(bytes).Replace(
            "\"desiredValue\":", "\"authorizeReset\":true,\"desiredValue\":", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => BaselinePreviewNormalizer.Parse(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>Duplicated JSON properties are rejected instead of taking the last source value.</summary>
    [Fact]
    public void DuplicateRootPropertyIsRejected()
    {
        var bytes = Build([Row("EX-1", "R001", "Computer", "DWORD:1")]);
        var text = Encoding.UTF8.GetString(bytes).Replace(
            "\"source\":", "\"source\":\"ASD\",\"source\":", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => BaselinePreviewNormalizer.Parse(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>The normalized source inventory is independently bounded by rule count.</summary>
    [Fact]
    public void RulePopulationBeyondLimitIsRejected()
    {
        var rows = Enumerable.Range(0, 2_001).Select(
            index => Row("EX-" + index.ToString(System.Globalization.CultureInfo.InvariantCulture), "R001", "Computer", "DWORD:1")).ToArray();
        Assert.Throws<InvalidDataException>(() => BaselinePreviewNormalizer.Parse(Build(rows)));
    }

    /// <summary>Source scope is explicit, not inferred from Windows or the catalog.</summary>
    [Fact]
    public void UnrecognizedScopeIsRejected() =>
        Assert.Throws<InvalidDataException>(() => BaselinePreviewNormalizer.Parse(
            Build([Row("EX-1", "R001", "Machine", "DWORD:1")])));

    /// <summary>A UTF-8 BOM does not grant more permissive record parsing.</summary>
    [Fact]
    public void Utf8BomRetainsFailClosedAuthorization()
    {
        var input = Build([Row("EX-1", "R001", "Computer", "DWORD:1")]);
        var bytes = new byte[] { 239, 187, 191 }.Concat(input).ToArray();
        var preview = BaselinePreviewNormalizer.Parse(bytes);
        Assert.Equal(1, preview.TentativeMatches);
        Assert.False(preview.MayApply);
    }

    private static object Row(string id, string? localId, string scope, string value) => new
    {
        ruleId = id,
        localId,
        scope,
        desiredValue = value,
        sourceReference = "source-section/1",
    };

    private static byte[] Build(object[] rules, string source = "Microsoft") =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            format = "windows-hardening.normalized-baseline/1",
            source,
            version = "2026-offline-candidate",
            sourceSha256 = Hash,
            rules,
        });
}
