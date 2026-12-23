// <copyright file="CatalogExpansionIntakeContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

/// <summary>Independently tests unqualified additive intake without modifying the installed policy catalog.</summary>
public sealed class CatalogExpansionIntakeContracts
{
    private static readonly IReadOnlyList<CatalogEntry> Original = Catalog.LoadEmbedded();

    /// <summary>A new identity may be recorded only as unqualified review evidence.</summary>
    [Fact]
    public void ExactOriginalPrefixAndNewSourceProvenanceRemainReadOnly()
    {
        var extra = Extension();
        byte[] bytes = Encode([.. Original, extra]);
        var result = CatalogExpansionIntake.Inspect(bytes);
        Assert.Single(result.PendingEntries);
        Assert.Equal(extra, result.PendingEntries[0]);
        Assert.Equal(64, result.CandidateSha256.Length);
        Assert.False(result.CanApply);
        Assert.False(result.CanReset);
        Assert.False(RuleQualificationRegistry.Inspect(extra).CanSelect);
        Assert.False(DefaultResetMapping.Inspect(extra).CanReset);
        Assert.False(BrokerAdmissionGate.Assess(new MutationEnvelope(
            Guid.NewGuid(), "Apply", Catalog.ExpectedHash, [extra.Id])).Permitted);
    }

    /// <summary>The old 342-record baseline remains immutable and cannot be truncated or used alone as an extension.</summary>
    [Fact]
    public void MissingOrAlteredOriginalBaselineIsRejected()
    {
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(Encode(Original)));
        var mutated = Original.ToArray();
        mutated[0] = mutated[0] with { Label = "Untrusted label substitution" };
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(
            Encode([.. mutated, Extension()])));
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(
            Encode([.. Original.Skip(1), Extension()])));
    }

    /// <summary>Colliding, lowercase or path-like proposed IDs cannot enter the review set.</summary>
    /// <param name="id">The forged proposal identity.</param>
    [Theory]
    [InlineData("R001")]
    [InlineData("review-001")]
    [InlineData("../POLICY")]
    [InlineData("X 001")]
    public void DuplicateOrUnsafeProposedIdentityIsRejected(string id)
    {
        var record = Extension() with { Id = id };
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(
            Encode([.. Original, record])));
    }

    /// <summary>No source provenance is inferred or silently invented for new entries.</summary>
    [Fact]
    public void ProposedRecordMissingSourceEvidenceIsRejected()
    {
        var record = Extension() with { Evidence = null };
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(
            Encode([.. Original, record])));
    }

    /// <summary>Ambiguous JSON properties must not be accepted as catalog input.</summary>
    [Fact]
    public void DuplicateJsonPropertyIsRejected()
    {
        string encoded = Encoding.UTF8.GetString(Encode([.. Original, Extension()]));
        const string original = "\"Id\":\"R001\"";
        Assert.Contains(original, encoded, StringComparison.Ordinal);
        string mutated = encoded.Replace(original, "\"Id\":\"R001\",\"Id\":\"R001\"", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(Encoding.UTF8.GetBytes(mutated)));
    }

    /// <summary>Large input is rejected before deserialization or resource allocation.</summary>
    [Fact]
    public void OversizedInputIsRejected()
    {
        byte[] oversized = new byte[(8 * 1024 * 1024) + 1];
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(oversized));
    }

    /// <summary>Every required proposed-policy field must be present and well formed.</summary>
    [Fact]
    public void InvalidMetadataCannotEnterUnqualifiedCandidateIntake()
    {
        var valid = Extension();
        CatalogEntry[] invalid =
        [
            valid with { Id = "BAD" },
            valid with { Id = new string('X', 65) },
            valid with { Kind = " " },
            valid with { Category = " " },
            valid with { Topic = " " },
            valid with { Label = " " },
            valid with { Scope = "Machine" },
            valid with { Key = " " },
            valid with { Name = " " },
            valid with { Value = " " },
            valid with { Tier = " " },
            valid with { Page = " " },
            valid with { Reference = null },
            valid with { Evidence = " " },
            valid with { MinBuild = 0 },
        ];
        foreach (CatalogEntry entry in invalid)
        {
            Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(
                Encode([.. Original, entry])));
        }
    }

    /// <summary>Unknown adapter categories remain candidates, not executable policies.</summary>
    [Fact]
    public void UnsupportedNewAdapterIsReadOnlyPendingReview()
    {
        CatalogEntry proposed = Extension() with { Kind = "WDAC" };
        var result = CatalogExpansionIntake.Inspect(Encode([.. Original, proposed]));
        Assert.Single(result.PendingEntries);
        Assert.False(result.CanApply);
        Assert.False(result.CanReset);
        Assert.False(RuleQualificationRegistry.Inspect(proposed).CanSelect);
    }

    /// <summary>Candidate digests bind exact submitted bytes and multiple pending IDs stay ordered.</summary>
    [Fact]
    public void CandidateDigestAndPendingOrderAreImmutable()
    {
        var first = Extension();
        var second = Extension() with { Id = "CIS-W11-0002" };
        byte[] bytes = Encode([.. Original, first, second]);
        var preview = CatalogExpansionIntake.Inspect(bytes);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(bytes)), preview.CandidateSha256);
        Assert.Equal([first.Id, second.Id], preview.PendingEntries.Select(x => x.Id).ToArray());
        var rows = Assert.IsAssignableFrom<IList<CatalogEntry>>(preview.PendingEntries);
        Assert.Throws<NotSupportedException>(() => rows[0] = second);
        Assert.False(preview.CanApply);
    }

    /// <summary>Two proposals cannot reuse one identity, including mixed-case aliases.</summary>
    [Fact]
    public void DuplicatedExpansionIdentityCannotEnterCandidate()
    {
        var first = Extension();
        var second = Extension() with { Id = first.Id };
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(
            Encode([.. Original, first, second])));
    }

    /// <summary>Nonarray, empty and malformed UTF-8 cannot bypass structural preflight.</summary>
    [Fact]
    public void MalformedCatalogCandidateIsRejectedBeforeRecordAdmission()
    {
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(ReadOnlyMemory<byte>.Empty));
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect("{}"u8.ToArray()));
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(new byte[] { 0xFF }));
    }

    /// <summary>Proposals cannot smuggle an unsupported executable field into the candidate schema.</summary>
    [Fact]
    public void UnknownExpansionPropertyIsRejected()
    {
        string original = Encoding.UTF8.GetString(Encode([.. Original, Extension()]));
        const string marker = "\"Id\":\"UPSTREAM-W11-0001\"";
        Assert.Contains(marker, original, StringComparison.Ordinal);
        string malformed = original.Replace(
            marker,
            "\"Id\":\"UPSTREAM-W11-0001\",\"Execute\":true",
            StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(
            Encoding.UTF8.GetBytes(malformed)));
    }

    /// <summary>The byte budget accepts its exact finite maximum and rejects the next byte.</summary>
    [Fact]
    public void ExactMaximumCandidateByteBudgetIsAdmittedOnlyAsPending()
    {
        byte[] valid = Encode([.. Original, Extension()]);
        byte[] padded = new byte[8 * 1024 * 1024];
        Array.Fill(padded, (byte)' ');
        valid.CopyTo(padded, 0);
        var preview = CatalogExpansionIntake.Inspect(padded);
        Assert.Single(preview.PendingEntries);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(padded)), preview.CandidateSha256);

        byte[] tooLong = new byte[padded.Length + 1];
        Array.Fill(tooLong, (byte)' ');
        valid.CopyTo(tooLong, 0);
        var failure = Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(tooLong));
        Assert.Equal("Catalog expansion input is empty or oversized.", failure.Message);
    }

    /// <summary>Empty input has a distinct bounded-input rejection even though it is invalid JSON.</summary>
    [Fact]
    public void EmptyCandidateProducesExplicitBoundedInputFailure()
    {
        var failure = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(ReadOnlyMemory<byte>.Empty));
        Assert.Equal("Catalog expansion input is empty or oversized.", failure.Message);
    }

    /// <summary>Array elements cannot be substituted with nulls or scalar JSON values.</summary>
    [Fact]
    public void NonObjectAppendedEntryFailsBeforeDeserialization()
    {
        CatalogEntry?[] rows = [.. Original, null];
        var failure = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(JsonSerializer.SerializeToUtf8Bytes(rows)));
        Assert.Equal("Candidate records must be JSON objects.", failure.Message);
    }

    /// <summary>Canonical ID boundaries include the upper ASCII letter and digit, but no mixed-case alias.</summary>
    [Fact]
    public void CanonicalIdsPermitExactSafeBoundaries()
    {
        foreach (string id in new[] { "Z999", new string('Z', 64), "Z001" })
        {
            var result = CatalogExpansionIntake.Inspect(Encode([.. Original, Extension() with { Id = id }]));
            Assert.Equal(id, Assert.Single(result.PendingEntries).Id);
            Assert.False(result.CanApply);
        }
    }

    /// <summary>The internal ID validator must fail closed for an unexpected null caller value.</summary>
    [Fact]
    public void NullIdentityCannotBypassPrivateCanonicalIdGuard()
    {
        var method = typeof(CatalogExpansionIntake).GetMethod(
            "IsCanonicalId", BindingFlags.Static | BindingFlags.NonPublic);
        Assert.NotNull(method);
        Assert.False(Assert.IsType<bool>(method.Invoke(null, [null])));
    }

    /// <summary>Fail-closed baseline substitution, duplicates, and invalid byte encoding retain diagnostic classes.</summary>
    [Fact]
    public void RejectedCatalogInputsKeepPreciseNonExecutableDiagnostics()
    {
        var truncated = Assert.Throws<InvalidDataException>(() => CatalogExpansionIntake.Inspect(Encode(Original)));
        Assert.Equal("Candidate must append records after the complete original catalog.", truncated.Message);
        var modified = Original.ToArray();
        modified[0] = modified[0] with { Label = "Untrusted substitution" };
        var substitution = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(Encode([.. modified, Extension()])));
        Assert.Equal("Candidate modified or reordered an immutable original control.", substitution.Message);
        var duplicate = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(Encode([.. Original, Extension() with { Id = Original[0].Id }])));
        Assert.Equal("Proposed control is unidentifiable, duplicated or missing provenance.", duplicate.Message);
        var malformed = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(new byte[] { 0xFF }));
        Assert.Equal("Catalog expansion JSON is malformed.", malformed.Message);
    }

    /// <summary>Duplicate JSON properties cannot bypass the pre-deserialization ambiguity check.</summary>
    [Fact]
    public void DuplicateJsonFieldFailsWithExplicitPreflightDiagnostic()
    {
        string json = Encoding.UTF8.GetString(Encode([.. Original, Extension()]));
        const string marker = "\"Id\":\"R001\"";
        Assert.Contains(marker, json, StringComparison.Ordinal);
        string duplicate = json.Replace(marker, "\"Id\":\"R001\",\"Id\":\"R001\"", StringComparison.Ordinal);
        var failure = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(Encoding.UTF8.GetBytes(duplicate)));
        Assert.Equal("Candidate contains duplicate record properties.", failure.Message);
    }

    /// <summary>Missing source evidence cannot be disguised by otherwise canonical proposed metadata.</summary>
    [Fact]
    public void WhitespaceMetadataFailsWithSpecificSourceAdmissionDiagnostic()
    {
        var failure = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(Encode([.. Original, Extension() with { Evidence = " " }])));
        Assert.Equal("Proposed control is unidentifiable, duplicated or missing provenance.", failure.Message);
    }

    /// <summary>Syntax deviation cannot be reinterpreted as a valid catalog extension.</summary>
    /// <param name="trailingComma">Test input for the documented contract.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TrailingCommaOrCommentIsMalformedSource(bool trailingComma)
    {
        string input = Encoding.UTF8.GetString(Encode([.. Original, Extension()]));
        string malformed = trailingComma
            ? input[..^1] + ",]"
            : "[/* unsourced comment */" + input[1..];
        var failure = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(Encoding.UTF8.GetBytes(malformed)));
        Assert.Equal("Catalog expansion JSON is malformed.", failure.Message);
    }

    /// <summary>A required non-null ID must fail deserialization before admission; changing that contract is observable.</summary>
    [Fact]
    public void NullRequiredIdIsRejectedWithMalformedSourceDiagnostic()
    {
        string source = Encoding.UTF8.GetString(Encode([.. Original, Extension()]));
        const string marker = "\"Id\":\"UPSTREAM-W11-0001\"";
        Assert.Contains(marker, source, StringComparison.Ordinal);
        string invalid = source.Replace(marker, "\"Id\":null", StringComparison.Ordinal);
        var rejected = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(Encoding.UTF8.GetBytes(invalid)));
        Assert.Equal("Catalog expansion JSON is malformed.", rejected.Message);
    }

    /// <summary>A user-scope proposed rule remains an unqualified but syntactically valid identity.</summary>
    [Fact]
    public void ExactUserScopeCanBeRecordedOnlyAsPending()
    {
        CatalogEntry entry = Extension() with { Scope = "User" };
        var result = CatalogExpansionIntake.Inspect(Encode([.. Original, entry]));
        Assert.Equal("User", Assert.Single(result.PendingEntries).Scope);
        Assert.False(result.CanApply);
        Assert.False(result.CanReset);
        Assert.False(RuleQualificationRegistry.Inspect(entry).CanSelect);
    }

    /// <summary>Depth above the strict configured bound cannot enter the review path.</summary>
    [Fact]
    public void DeepNestedNonobjectRecordMustFailAtJsonParsingBoundary()
    {
        string json = Encoding.UTF8.GetString(Encode([.. Original, Extension()]));
        const string deep = ",[[[[[[[[0]]]]]]]]]";
        string invalid = json[..^1] + deep;
        var failure = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(Encoding.UTF8.GetBytes(invalid)));
        Assert.Equal("Catalog expansion JSON is malformed.", failure.Message);
    }

    /// <summary>Invalid UTF-8 inside a candidate label must not be replaced or normalized.</summary>
    [Fact]
    public void InvalidUtf8InCandidateLabelMustFailBeforeJsonAdmission()
    {
        byte[] input = Encode([.. Original, Extension()]);
        ReadOnlySpan<byte> marker = "Unadmitted synthetic policy proposal"u8;
        int start = input.AsSpan().IndexOf(marker);
        Assert.True(start >= 0);
        input[start] = 0xff;
        var failure = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(input));
        Assert.Equal("Catalog expansion JSON is malformed.", failure.Message);
    }

    /// <summary>Null and nonarray roots are rejected before the array deserializer is called.</summary>
    /// <param name="untrusted">Test input for the documented contract.</param>
    [Theory]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("\"string\"")]
    [InlineData("42")]
    public void NonArrayRootsCannotReachArrayDeserialization(string untrusted)
    {
        var rejected = Assert.Throws<InvalidDataException>(() =>
            CatalogExpansionIntake.Inspect(Encoding.UTF8.GetBytes(untrusted)));
        Assert.Equal("Candidate must append records after the complete original catalog.", rejected.Message);
    }

    /// <summary>Admission requires a strict decoder even when another JSON parser also rejects malformed bytes.</summary>
    [Fact]
    public void StrictUtf8DecoderMustThrowOnInvalidByteSequencesIndependentlyOfJsonParsing()
    {
        var field = typeof(CatalogExpansionIntake).GetField(
            "StrictUtf8", BindingFlags.Static | BindingFlags.NonPublic);
        Assert.NotNull(field);
        var encoding = Assert.IsAssignableFrom<Encoding>(field.GetValue(null));
        Assert.IsType<DecoderExceptionFallback>(encoding.DecoderFallback);
        Assert.Throws<DecoderFallbackException>(() => encoding.GetString(new byte[] { 0xff }));
    }

    private static CatalogEntry Extension() => Original[0] with
    {
        Id = "UPSTREAM-W11-0001",
        Label = "Unadmitted synthetic policy proposal",
        Reference = "https://example.invalid/source",
        Evidence = "Test fixture, not independent policy review",
        MinBuild = 22000,
        CustomOnly = true,
    };

    private static byte[] Encode(IEnumerable<CatalogEntry> entries) =>
        JsonSerializer.SerializeToUtf8Bytes(entries);
}
