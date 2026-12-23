// <copyright file="ReadOnlyDisaStigXccdfContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using System.Text;
using Xunit;

/// <summary>Official V2R11 source and bounded untrusted XCCDF parser contract tests.</summary>
public sealed class ReadOnlyDisaStigXccdfContracts
{
    private const string Begin = "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.1\" id=\"Microsoft_Windows_11_STIG\"><version>2</version>";
    private const string End = "</Benchmark>";
    private const string OneGroup = "<Group id=\"V-123\"><Rule id=\"SV-123r9_rule\" severity=\"high\">" +
        "<version>WN11-00-123</version><title>Example only</title><fixtext>Check with an expert</fixtext>" +
        "<check><check-content>Inspect copied configuration</check-content></check></Rule></Group>";

    /// <summary>A source-only synthetic record never authorizes applying policies.</summary>
    [Fact]
    public void OneCopiedRuleParsesWithoutAuthority()
    {
        DisaStigXccdfSnapshot value = Parse(Begin + OneGroup +
            "<Profile id=\"MAC-1_Public\"><select idref=\"V-123\" selected=\"true\" /></Profile>" + End);
        Assert.Equal("Microsoft_Windows_11_STIG", value.BenchmarkId);
        Assert.Equal("2", value.Version);
        DisaStigSourceRule rule = Assert.Single(value.Rules);
        Assert.Equal("V-123", rule.VulnerabilityId);
        Assert.Equal("SV-123r9_rule", rule.RuleId);
        Assert.Equal("high", rule.Severity);
        Assert.Equal("Check with an expert", rule.FixText);
        Assert.Equal(1, Assert.Single(value.Profiles).SelectedTrue);
        Assert.False(value.MayApply);
        Assert.False(value.EffectiveEnforcementKnown);
        Assert.False(value.SourceIndependentlyVerified);
    }

    /// <summary>The exact official DISA V2R11 XML fixture must satisfy the independent record-count oracle.</summary>
    [Fact]
    public void PinnedOfficialDisaxccdfHas257RealSourceRules()
    {
        string fixture = Path.Combine(AppContext.BaseDirectory, "Fixtures", "DISA_Win11_V2R11.xccdf.xml");
        byte[] original = File.ReadAllBytes(fixture);
        Assert.Equal(
            "97680465c4cf44a9be234292f8414f0fe8f4ca8ee8915a2e3f23d840684afde6",
            Convert.ToHexStringLower(SHA256.HashData(original)));
        DisaStigXccdfSnapshot result = ReadOnlyDisaStigXccdfPreview.Parse(original);
        Assert.Equal("2", result.Version);
        Assert.Equal("2026-09-01", result.SourceStatusDate);
        Assert.Equal(257, result.Rules.Count);
        Assert.Equal(257, result.Rules.Select(x => x.VulnerabilityId).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(257, result.Rules.Select(x => x.RuleId).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(27, result.Rules.Count(x => string.Equals(x.Severity, "high", StringComparison.Ordinal)));
        Assert.Equal(215, result.Rules.Count(x => string.Equals(x.Severity, "medium", StringComparison.Ordinal)));
        Assert.Equal(15, result.Rules.Count(x => string.Equals(x.Severity, "low", StringComparison.Ordinal)));
        Assert.All(result.Rules, x =>
        {
            Assert.False(string.IsNullOrWhiteSpace(x.CheckText));
            Assert.False(string.IsNullOrWhiteSpace(x.FixText));
            Assert.False(string.IsNullOrWhiteSpace(x.Title));
        });
        Assert.Equal(9, result.Profiles.Count);
        Assert.All(result.Profiles, x => Assert.Equal(257, x.SelectedTrue + x.SelectedFalse));
        Assert.False(result.MayApply);
        Assert.False(result.EffectiveEnforcementKnown);
        Assert.False(result.SourceIndependentlyVerified);
    }

    /// <summary>The real source must preserve CCI, check reference and all original profile selections.</summary>
    [Fact]
    public void PinnedOfficialDisaxccdfPreservesSourceProvenanceAndMembership()
    {
        string fixture = Path.Combine(AppContext.BaseDirectory, "Fixtures", "DISA_Win11_V2R11.xccdf.xml");
        DisaStigXccdfSnapshot result = ReadOnlyDisaStigXccdfPreview.Parse(File.ReadAllBytes(fixture));
        DisaStigSourceRule first = result.Rules[0];
        Assert.Equal("V-253254", first.VulnerabilityId);
        Assert.Equal("SRG-OS-000480-GPOS-00227", first.SourceGroupTitle);
        Assert.Contains("CCI-000366", first.CciIdentifiers, StringComparer.Ordinal);
        Assert.Equal("Microsoft_Windows_11__STIG.xml", first.CheckReferenceHref);
        Assert.Equal("M", first.CheckReferenceName);
        Assert.StartsWith("F-", first.FixReferenceId, StringComparison.Ordinal);
        Assert.False(string.IsNullOrWhiteSpace(first.SourceDescription));
        Assert.Equal(280, result.Rules.Sum(x => x.CciIdentifiers.Count));
        Assert.All(result.Rules, rule =>
        {
            Assert.NotEmpty(rule.CciIdentifiers);
            Assert.All(rule.CciIdentifiers, cci => Assert.StartsWith("CCI-", cci, StringComparison.Ordinal));
            Assert.False(string.IsNullOrWhiteSpace(rule.SourceGroupTitle));
            Assert.False(string.IsNullOrWhiteSpace(rule.FixReferenceId));
            Assert.False(string.IsNullOrWhiteSpace(rule.SourceDescription));
        });
        Assert.Equal(9, result.Profiles.Count);
        Assert.All(result.Profiles, profile =>
        {
            Assert.Equal(257, profile.SelectedVulnerabilityIds.Count);
            Assert.Empty(profile.ExcludedVulnerabilityIds);
            Assert.Equal(257, profile.SelectedTrue);
            Assert.False(string.IsNullOrWhiteSpace(profile.SourceTitle));
            Assert.Equal(257, profile.SelectedVulnerabilityIds.Distinct(StringComparer.Ordinal).Count());
            Assert.Contains("V-253254", profile.SelectedVulnerabilityIds, StringComparer.Ordinal);
        });
        Assert.False(result.MayApply);
        Assert.False(result.SourceIndependentlyVerified);
    }

    /// <summary>Unqualified top-level and nested rules may not be silently omitted.</summary>
    [Fact]
    public void UnexpectedTopLevelRuleIsRejected() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin + OneGroup +
            "<Rule id=\"SV-444r1_rule\" severity=\"high\" />" + End));

    /// <summary>Duplicate source CCI references are rejected instead of merged.</summary>
    [Fact]
    public void DuplicateCciIdentifiersAreRejected() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin + OneGroup.Replace(
            "<check>",
            "<ident system=\"http://cyber.mil/cci\">CCI-000366</ident><ident system=\"http://cyber.mil/cci\">CCI-000366</ident><check>",
            StringComparison.Ordinal) + End));

    /// <summary>DTD processing and untrusted external sources are prohibited.</summary>
    [Fact]
    public void XmlExternalEntityIsRejected()
    {
        string source = "<!DOCTYPE Benchmark [<!ENTITY xxe SYSTEM \"file:///C:/Windows/win.ini\">]>" +
            Begin + OneGroup + End;
        Assert.Throws<InvalidDataException>(() => Parse(source));
    }

    /// <summary>Unsupported XCCDF namespaces and unrelated benchmarks cannot be imported.</summary>
    /// <param name="source">Test input for the documented contract.</param>
    [Theory]
    [InlineData("<Benchmark id=\"Microsoft_Windows_11_STIG\" />")]
    [InlineData("<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.1\" id=\"other\" />")]
    public void IncorrectRootIsRejected(string source) =>
        Assert.Throws<InvalidDataException>(() => Parse(source));

    /// <summary>Unknown metadata namespaces cannot silently alter the source meaning.</summary>
    [Fact]
    public void ForeignElementNamespaceIsRejected() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin + OneGroup +
            "<odd:flag xmlns:odd=\"urn:unqualified-extension\"/>" + End));

    /// <summary>Vulnerability identities must remain unique.</summary>
    [Fact]
    public void DuplicateVulnerabilityGroupIsRejected() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin + OneGroup + OneGroup + End));

    /// <summary>Profile idrefs resolve to XCCDF V-group identities, not an SV rule ID.</summary>
    [Fact]
    public void UnknownProfileSelectionIsRejected() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin + OneGroup +
            "<Profile id=\"p\"><select idref=\"SV-123r9_rule\" selected=\"true\" /></Profile>" + End));

    /// <summary>No imported rule has authority when its check text is absent.</summary>
    [Fact]
    public void MissingCheckContentIsRejected() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin +
            OneGroup.Replace("<check-content>Inspect copied configuration</check-content>", string.Empty, StringComparison.Ordinal) +
            End));

    /// <summary>Missing fix guidance cannot be admitted as a complete DISA rule.</summary>
    [Fact]
    public void MissingFixIsRejected() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin +
            OneGroup.Replace("<fixtext>Check with an expert</fixtext>", string.Empty, StringComparison.Ordinal) + End));

    /// <summary>Oversized sources are stopped before DOM loading.</summary>
    [Fact]
    public void BoundedSourceBytesAreEnforced()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyDisaStigXccdfPreview.Parse(new byte[4_000_001]));
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyDisaStigXccdfPreview.Parse(ReadOnlyMemory<byte>.Empty));
    }

    /// <summary>Non-standard severity values cannot silently receive policy rankings.</summary>
    [Fact]
    public void UnknownSeverityIsRejected() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin +
            OneGroup.Replace("severity=\"high\"", "severity=\"extreme\"", StringComparison.Ordinal) + End));

    /// <summary>Official CCI lexical system identity is retained as source data, not a network endpoint.</summary>
    [Fact]
    public void OriginalCciIdentifierSystemPreservedWithoutApplyAuthority()
    {
        string group = OneGroup.Replace(
            "<check>",
            "<ident system=\"http://cyber.mil/cci\">CCI-000366</ident><check>",
            StringComparison.Ordinal);
        DisaStigXccdfSnapshot parsed = Parse(Begin + group + End);
        Assert.Equal("CCI-000366", Assert.Single(Assert.Single(parsed.Rules).CciIdentifiers));
        Assert.False(parsed.MayApply);
        Assert.False(parsed.SourceIndependentlyVerified);
    }

    /// <summary>Unreviewed or substituted CCI system URIs cannot silently erase an official CCI reference.</summary>
    /// <param name="system">An unqualified copied CCI system value.</param>
    [Theory]
    [InlineData("https://cyber.mil/cci")]
    [InlineData("http://cyber.mil/cci/")]
    [InlineData("http://untrusted.invalid/cci")]
    [InlineData("")]
    public void SubstitutedCciIdentifierSystemsFailClosed(string system)
    {
        string group = OneGroup.Replace(
            "<check>",
            "<ident system=\"" + system + "\">CCI-000366</ident><check>",
            StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Parse(Begin + group + End));
    }

    /// <summary>Missing CCI system attributes are rejected rather than silently ignored.</summary>
    [Fact]
    public void MissingCciIdentifierSystemFailsClosed() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin +
            OneGroup.Replace("<check>", "<ident>CCI-000366</ident><check>", StringComparison.Ordinal) + End));

    /// <summary>HTTPS is not interchangeable with the copied official XCCDF namespace identifier.</summary>
    [Fact]
    public void RewrittenXccdfNamespaceMustNotBeAccepted() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin.Replace(
            "http://checklists.nist.gov/xccdf/1.1",
            "https://checklists.nist.gov/xccdf/1.1",
            StringComparison.Ordinal) + OneGroup + End));

    /// <summary>The copied Dublin Core XML namespace is exact lexical metadata, not a fetched address.</summary>
    [Fact]
    public void OriginalDublinCoreMetadataDoesNotConferPolicyAuthority()
    {
        DisaStigXccdfSnapshot parsed = Parse(Begin + OneGroup +
            "<dc:title xmlns:dc=\"http://purl.org/dc/elements/1.1/\">Original source metadata</dc:title>" + End);
        Assert.Single(parsed.Rules);
        Assert.False(parsed.MayApply);
    }

    /// <summary>Changing the copied Dublin Core namespace to HTTPS is an incompatible XML identity.</summary>
    [Fact]
    public void RewrittenDublinCoreNamespaceIsRejected() =>
        Assert.Throws<InvalidDataException>(() => Parse(Begin + OneGroup +
            "<dc:title xmlns:dc=\"https://purl.org/dc/elements/1.1/\">Spoofed metadata</dc:title>" + End));

    /// <summary>An empty V suffix must not be treated as a valid numeric identity.</summary>
    [Fact]
    public void EmptyVulnerabilityNumberIsDenied()
    {
        string group = OneGroup.Replace(
            "Group id=\"V-123\"",
            "Group id=\"V-\"",
            StringComparison.Ordinal).Replace("SV-123r9_rule", "SV-r9_rule", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Parse(Begin + group + End));
    }

    /// <summary>The bounded DISA SV revision suffix must be nonempty ASCII digits.</summary>
    /// <param name="ruleId">An invalid copied SV identifier.</param>
    [Theory]
    [InlineData("SV-123r_rule")]
    [InlineData("SV-123rabc_rule")]
    [InlineData("SV-123r9x_rule")]
    [InlineData("SV-123r-1_rule")]
    [InlineData("SV-123r9_rule_extra")]
    public void InvalidSvRevisionIdentifierIsDenied(string ruleId)
    {
        string group = OneGroup.Replace("SV-123r9_rule", ruleId, StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Parse(Begin + group + End));
    }

    /// <summary>The CCI identifier suffix must be nonempty ASCII digits, not arbitrary copied text.</summary>
    /// <param name="cci">Malformed CCI reference source text.</param>
    [Theory]
    [InlineData("CCI-")]
    [InlineData("CCI-abc")]
    [InlineData("CCI-123x")]
    [InlineData("CCI-12-34")]
    public void InvalidCciNumericIdentityIsDenied(string cci)
    {
        string group = OneGroup.Replace(
            "<check>",
            "<ident system=\"http://cyber.mil/cci\">" + cci + "</ident><check>",
            StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Parse(Begin + group + End));
    }

    /// <summary>Conflicting critical copied rule elements cannot be silently reduced to the first value.</summary>
    /// <param name="field">A critical XCCDF Rule or Check XML element.</param>
    [Theory]
    [InlineData("<version>WN11-00-123</version>")]
    [InlineData("<title>Example only</title>")]
    [InlineData("<fixtext>Check with an expert</fixtext>")]
    [InlineData("<check><check-content>Inspect copied configuration</check-content></check>")]
    [InlineData("<check-content>Inspect copied configuration</check-content>")]
    public void DuplicatedRequiredRuleOrCheckFieldsAreDenied(string field)
    {
        string group = OneGroup.Replace(field, field + field, StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Parse(Begin + group + End));
    }

    /// <summary>Optional source fields cannot hide conflicting second values.</summary>
    /// <param name="field">An optional DISA source field.</param>
    /// <param name="insertBefore">Position of the source field in the copied XML.</param>
    [Theory]
    [InlineData("<title>Group label</title>", "<Rule")]
    [InlineData("<description>Copied description</description>", "<check>")]
    public void DuplicatedOptionalRuleFieldsAreDenied(string field, string insertBefore)
    {
        string group = OneGroup.Replace(
            insertBefore,
            field + field + insertBefore,
            StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Parse(Begin + group + End));
    }

    /// <summary>Only one benchmark version and status entry can identify a copied source.</summary>
    /// <param name="field">A root-level source identity field.</param>
    [Theory]
    [InlineData("<version>2</version>")]
    [InlineData("<status date=\"2026-09-01\">accepted</status>")]
    public void DuplicatedBenchmarkIdentityFieldsAreDenied(string field)
    {
        string benchmark = string.Equals(field, "<version>2</version>", StringComparison.Ordinal)
            ? Begin.Replace(field, field + field, StringComparison.Ordinal)
            : Begin + field + field;
        Assert.Throws<InvalidDataException>(() => Parse(benchmark + OneGroup + End));
    }

    /// <summary>Duplicated profile titles must not erase a contradictory source label.</summary>
    [Fact]
    public void DuplicatedProfileTitleIsDenied()
    {
        string profile = "<Profile id=\"p\"><title>First</title><title>Second</title>" +
            "<select idref=\"V-123\" selected=\"true\" /></Profile>";
        Assert.Throws<InvalidDataException>(() => Parse(Begin + OneGroup + profile + End));
    }

    /// <summary>Nested elements cannot silently be flattened into source-only scalar rule fields.</summary>
    /// <param name="original">Original synthetic leaf text element.</param>
    /// <param name="nested">Maliciously nested substitute element.</param>
    [Theory]
    [InlineData("<version>WN11-00-123</version>", "<version>WN11-<title>00</title>-123</version>")]
    [InlineData("<title>Example only</title>", "<title>Example <title>hidden</title> only</title>")]
    [InlineData("<fixtext>Check with an expert</fixtext>", "<fixtext>Check <title>hidden</title> with an expert</fixtext>")]
    [InlineData("<check-content>Inspect copied configuration</check-content>", "<check-content>Inspect <title>hidden</title> copied configuration</check-content>")]
    public void NestedRequiredRuleFieldsAreDenied(string original, string nested)
    {
        string group = OneGroup.Replace(original, nested, StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Parse(Begin + group + End));
    }

    /// <summary>Nested group titles cannot be normalized into unreviewed source labels.</summary>
    [Fact]
    public void NestedGroupTitleIsDenied()
    {
        string group = OneGroup.Replace(
            "<Rule", "<title>Group <title>hidden</title> label</title><Rule", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Parse(Begin + group + End));
    }

    /// <summary>Nested rule descriptions must fail closed rather than concatenate markup.</summary>
    [Fact]
    public void NestedRuleDescriptionIsDenied()
    {
        string group = OneGroup.Replace(
            "<check>",
            "<description>Summary <title>hidden</title></description><check>",
            StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Parse(Begin + group + End));
    }

    /// <summary>Nested profile titles cannot silently change copied source metadata.</summary>
    [Fact]
    public void NestedProfileTitleIsDenied()
    {
        string profile = "<Profile id=\"p\"><title>Safe <title>hidden</title></title>" +
            "<select idref=\"V-123\" selected=\"true\" /></Profile>";
        Assert.Throws<InvalidDataException>(() => Parse(Begin + OneGroup + profile + End));
    }

    /// <summary>Nested CCI content cannot be converted into an apparently valid identity.</summary>
    [Fact]
    public void NestedCciIdentityIsDenied()
    {
        string group = OneGroup.Replace(
            "<check>",
            "<ident system=\"http://cyber.mil/cci\"><title>CCI-</title>000366</ident><check>",
            StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Parse(Begin + group + End));
    }

    private static DisaStigXccdfSnapshot Parse(string text) =>
        ReadOnlyDisaStigXccdfPreview.Parse(Encoding.UTF8.GetBytes(text));
}
