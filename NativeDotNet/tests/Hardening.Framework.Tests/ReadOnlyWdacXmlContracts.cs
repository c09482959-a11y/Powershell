// <copyright file="ReadOnlyWdacXmlContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Real SiPolicy XML structure is inspected without granting deployment or effective-state claims.</summary>
public sealed class ReadOnlyWdacXmlContracts
{
    private const string Header = "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\">";
    private const string Footer = "</SiPolicy>";

    /// <summary>Captures independent source identities and feature counts without any Apply authority.</summary>
    [Fact]
    public void ReadOnlyPolicyXmlPreservesSourceCounts()
    {
        string source = Header +
            "<PolicyID>{11111111-1111-4111-8111-111111111111}</PolicyID>" +
            "<BasePolicyID>{22222222-2222-4222-8222-222222222222}</BasePolicyID>" +
            "<VersionEx>1.0.0.0</VersionEx>" +
            "<Rules><Rule><Option>Enabled:UMCI</Option></Rule></Rules>" +
            "<FileRules><Allow ID=\"ID_ALLOW_A\"/><Deny ID=\"ID_DENY_A\"/><FileAttrib ID=\"ID_ATTR_A\"/></FileRules>" +
            "<Signers><Signer ID=\"ID_SIGNER_A\"/></Signers>" + Footer;
        var preview = ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(source));
        Assert.Equal("11111111-1111-4111-8111-111111111111", preview.PolicyId);
        Assert.Equal("22222222-2222-4222-8222-222222222222", preview.BasePolicyId);
        Assert.Equal("1.0.0.0", preview.Version);
        Assert.Equal(1, preview.AllowRules);
        Assert.Equal(1, preview.DenyRules);
        Assert.Equal(1, preview.FileAttributes);
        Assert.Equal(1, preview.Signers);
        Assert.Equal(1, preview.RuleOptions);
        Assert.False(preview.MayApply);
        Assert.False(preview.SourceIndependentlyVerified);
        Assert.False(preview.EffectiveEnforcementKnown);
    }

    /// <summary>Options in real SiPolicy sources are nested inside Rule elements.</summary>
    [Fact]
    public void NestedWdacRuleOptionsAreCountedWithoutAuthorizingPolicy()
    {
        string source = Header + "<Rules><Rule><Option>Enabled:UMCI</Option></Rule>" +
            "<Rule><Option>Enabled:Audit Mode</Option></Rule></Rules>" + Footer;
        var candidate = ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(source));
        Assert.Equal(2, candidate.RuleOptions);
        Assert.False(candidate.MayApply);
        Assert.False(candidate.EffectiveEnforcementKnown);
    }

    /// <summary>Copied signer IDs and SignerId references are counted without claiming certificate trust.</summary>
    [Fact]
    public void CopiedSignerDefinitionsAndReferencesRemainUntrustedSourceEvidence()
    {
        string xml = Header +
            "<Signers><Signer ID=\"SIGNER_A\"/><Signer ID=\"SIGNER_B\"/></Signers>" +
            "<SigningScenarios><SigningScenario><ProductSigners>" +
            "<AllowedSigners><AllowedSigner SignerId=\"signer_a\"/></AllowedSigners>" +
            "<DeniedSigners><DeniedSigner SignerId=\"MISSING_SIGNER\"/></DeniedSigners>" +
            "</ProductSigners></SigningScenario></SigningScenarios>" + Footer;
        var candidate = ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(xml));
        Assert.Equal(2, candidate.Signers);
        Assert.Equal(2, candidate.SourceSignerDefinitions.Count);
        Assert.Equal(2, candidate.SourceSignerReferences.Count);
        Assert.Equal("SIGNER_A", candidate.SourceSignerDefinitions[0].SourceId);
        Assert.Equal("AllowedSigner", candidate.SourceSignerReferences[0].SourceElementName);
        Assert.True(candidate.SourceSignerReferences[0].HasCopiedDefinition);
        Assert.False(candidate.SourceSignerReferences[1].HasCopiedDefinition);
        Assert.Equal("MISSING_SIGNER", candidate.SourceSignerReferences[1].SignerSourceId);
        Assert.False(candidate.MayApply);
        Assert.False(candidate.SourceIndependentlyVerified);
        Assert.False(candidate.EffectiveEnforcementKnown);
    }

    /// <summary>Duplicate copied signer IDs must not silently bind distinct source records.</summary>
    [Fact]
    public void DuplicateCopiedSignerIdsAreRejectedWithoutDeployment()
    {
        string xml = Header +
            "<Signers><Signer ID=\"SIGNER_A\"/><Signer ID=\"signer_a\"/></Signers>" + Footer;
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(xml)));
    }

    /// <summary>Missing or unsafe signer source IDs fail closed.</summary>
    /// <param name="source">Test input for the documented contract.</param>
    [Theory]
    [InlineData("<Signer/>")]
    [InlineData("<Signer ID=\"\"/>")]
    [InlineData("<Signer ID=\"A/B\"/>")]
    public void MalformedCopiedSignerDefinitionIdRejected(string source)
    {
        string xml = Header + "<Signers>" + source + "</Signers>" + Footer;
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(xml)));
    }

    /// <summary>Unsafe copied reference IDs cannot be silently interpreted as effective signer relationships.</summary>
    /// <param name="node">Test input for the documented contract.</param>
    [Theory]
    [InlineData("<AllowedSigner SignerId=\"\"/>")]
    [InlineData("<AllowedSigner SignerId=\"Signer/Unsafe\"/>")]
    public void MalformedSignerIdReferenceFailsClosed(string node)
    {
        string xml = Header + "<SigningScenarios>" + node + "</SigningScenarios>" + Footer;
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(xml)));
    }

    /// <summary>Unknown copied source nodes with SignerId are occurrences only, not validated Allow or Deny policy.</summary>
    [Fact]
    public void UnrecognizedSignerReferenceElementDoesNotCreatePolicyAuthority()
    {
        string xml = Header + "<SigningScenarios><SourceOnly SignerId=\"SIGNER_Z\"/>" +
            "</SigningScenarios>" + Footer;
        var result = ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(xml));
        Assert.Single(result.SourceSignerReferences);
        Assert.Equal("SourceOnly", result.SourceSignerReferences[0].SourceElementName);
        Assert.False(result.SourceSignerReferences[0].HasCopiedDefinition);
        Assert.False(result.MayApply);
    }

    /// <summary>Copied signer reference rows are independently capped at 1024.</summary>
    [Fact]
    public void SignerReferenceOccurrenceLimitFailsClosed()
    {
        var input = new StringBuilder(Header + "<SigningScenarios>");
        for (int i = 0; i < 1025; i++)
        {
            input.Append("<AllowedSigner SignerId=\"S")
                .Append(i.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append("\"/>");
        }

        input.Append("</SigningScenarios>").Append(Footer);
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(input.ToString())));
    }

    /// <summary>Nested copied option strings remain visible, ordered and non-authorizing.</summary>
    [Fact]
    public void NestedCopiedRuleOptionsExposeSourceTextAndDuplicateOccurrences()
    {
        string xml = Header + "<Rules>" +
            "<Rule><Option>Enabled:UMCI</Option></Rule>" +
            "<Rule><Option>Enabled:Audit Mode</Option></Rule>" +
            "<Rule><Option>enabled:umci</Option></Rule></Rules>" + Footer;
        var result = ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(xml));
        Assert.Equal(3, result.RuleOptions);
        Assert.Equal(3, result.SourceRuleOptions.Count);
        Assert.Equal("Enabled:UMCI", result.SourceRuleOptions[0].CopiedText);
        Assert.Equal(1, result.SourceRuleOptions[0].SourceOrdinal);
        Assert.False(result.SourceRuleOptions[0].DuplicateInCopiedSource);
        Assert.Equal("Enabled:Audit Mode", result.SourceRuleOptions[1].CopiedText);
        Assert.True(result.SourceRuleOptions[2].DuplicateInCopiedSource);
        Assert.Equal(3, result.SourceRuleOptions[2].SourceOrdinal);
        Assert.False(result.MayApply);
        Assert.False(result.EffectiveEnforcementKnown);
        Assert.False(result.SourceIndependentlyVerified);
    }

    /// <summary>Unknown copied text is preserved as text, never silently accepted as a policy option.</summary>
    [Fact]
    public void UnknownCopiedOptionStaysSourceOnlyNotAuthoritative()
    {
        var result = ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(
            Header + "<Rules><Rule><Option>Made Up:Unapproved</Option></Rule></Rules>" + Footer));
        Assert.Equal("Made Up:Unapproved", Assert.Single(result.SourceRuleOptions).CopiedText);
        Assert.False(result.MayApply);
        Assert.False(result.EffectiveEnforcementKnown);
    }

    /// <summary>Unsafe or ambiguous copied rule option text must be rejected before UI rendering.</summary>
    /// <param name="node">Test input for the documented contract.</param>
    [Theory]
    [InlineData("<Option/>")]
    [InlineData("<Option>   </Option>")]
    [InlineData("<Option><Nested>Unknown</Nested></Option>")]
    public void EmptyOrNestedCopiedRuleOptionsFailClosed(string node)
    {
        string xml = Header + "<Rules><Rule>" + node + "</Rule></Rules>" + Footer;
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(xml)));
    }

    /// <summary>Copied WDAC source option text has a strict bounded length independent of input size.</summary>
    [Fact]
    public void ExcessivelyLongCopiedRuleOptionTextRejected()
    {
        string xml = Header + "<Rules><Rule><Option>" + new string('X', 257) +
            "</Option></Rule></Rules>" + Footer;
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(xml)));
    }

    /// <summary>Copied rule option inventories remain bounded independently of the XML element budget.</summary>
    [Fact]
    public void MoreThan1024CopiedRuleOptionsRejected()
    {
        var sb = new StringBuilder(Header + "<Rules>");
        for (int i = 0; i < 1025; i++)
        {
            sb.Append("<Rule><Option>Unknown:").Append(i).Append("</Option></Rule>");
        }

        sb.Append("</Rules>").Append(Footer);
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(
            Encoding.UTF8.GetBytes(sb.ToString())));
    }

    /// <summary>Two options in one copied Rule conflict with the local Windows SiPolicy RuleType shape.</summary>
    [Fact]
    public void MultipleOptionsInSingleCopiedRuleRejected()
    {
        const string rules = "<Rule><Option>Enabled:UMCI</Option>" +
            "<Option>Enabled:Audit Mode</Option></Rule>";
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(
            Encoding.UTF8.GetBytes(Header + "<Rules>" + rules + "</Rules>" + Footer)));
    }

    /// <summary>Rules are required to contain one copied Option rather than silently inventing a setting.</summary>
    [Fact]
    public void RuleWithoutOptionFailsClosed()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(
            Encoding.UTF8.GetBytes(Header + "<Rules><Rule/></Rules>" + Footer)));
    }

    /// <summary>Top-level Option elements within Rules cannot masquerade as a valid Rule node.</summary>
    [Fact]
    public void RulesDirectOptionRejected()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(
            Encoding.UTF8.GetBytes(Header +
                "<Rules><Option>Enabled:Audit Mode</Option></Rules>" + Footer)));
    }

    /// <summary>A Rule with an unknown extra child cannot be treated as a schema-shaped option.</summary>
    [Fact]
    public void UnknownAdditionalChildInRuleFailsClosed()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(
            Encoding.UTF8.GetBytes(Header +
                "<Rules><Rule><Option>Enabled:UMCI</Option><Unknown/></Rule></Rules>" + Footer)));
    }

    /// <summary>The parser never resolves external entities or file reads.</summary>
    [Fact]
    public void DtdAndEntityAreRejected()
    {
        byte[] bytes = Encoding.UTF8.GetBytes(
            "<!DOCTYPE SiPolicy [<!ENTITY secret SYSTEM \"file:///C:/Windows/win.ini\">]>" +
            Header + "<PolicyID>&secret;</PolicyID>" + Footer);
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(bytes));
    }

    /// <summary>An unrelated XML root cannot masquerade as a WDAC policy.</summary>
    [Fact]
    public void WrongNamespaceIsRejected()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(
            Encoding.UTF8.GetBytes("<SiPolicy><PolicyID>anything</PolicyID></SiPolicy>")));
    }

    /// <summary>Duplicate policy identity is rejected rather than choosing one.</summary>
    [Fact]
    public void DuplicatePolicyIdentityIsRejected()
    {
        string source = Header + "<PolicyID>{11111111-1111-4111-8111-111111111111}</PolicyID>" +
            "<PolicyID>{22222222-2222-4222-8222-222222222222}</PolicyID>" + Footer;
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(source)));
    }

    /// <summary>Malformed policy identifiers do not become authenticated or deployable.</summary>
    [Fact]
    public void NonGuidSourcePolicyIdIsRejected()
    {
        string source = Header + "<PolicyID>invalid</PolicyID>" + Footer;
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(source)));
    }

    /// <summary>Limits avoid unbounded DOM amplification and memory use.</summary>
    [Fact]
    public void OversizedSourceIsRejected()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(
            Enumerable.Repeat((byte)65, 1_000_001).ToArray()));
    }

    /// <summary>Empty, malformed and untrusted inputs remain deny-only.</summary>
    [Fact]
    public void EmptyAndMalformedXmlAreRejected()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(ReadOnlyMemory<byte>.Empty));
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(
            Encoding.UTF8.GetBytes(Header + "<Rules>")));
    }

    /// <summary>Duplicate FileRules sections are ambiguous source evidence.</summary>
    [Fact]
    public void DuplicatePolicySectionsAreRejected()
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacXmlPreview.Parse(
            Encoding.UTF8.GetBytes(Header + "<FileRules/><FileRules/>" + Footer)));
    }

    /// <summary>Copied WDAC rule-level source identities are retained without introducing policy authority.</summary>
    [Fact]
    public void OriginalAllowDenyAndFileAttribIdsAreVisibleButNotDeployable()
    {
        string xml = Header + "<FileRules>" +
            "<Allow ID=\"ID_ALLOW_A\"/><Deny ID=\"ID_DENY_B\"/>" +
            "<FileAttrib ID=\"ID_ATTR_C\"/>" + "</FileRules>" + Footer;
        ReadOnlyWdacXmlCandidate candidate = ReadOnlyWdacXmlPreview.Parse(
            Encoding.UTF8.GetBytes(xml));
        Assert.Equal(3, candidate.SourceFileRules.Count);
        Assert.Equal(
            ("Allow", "ID_ALLOW_A"),
            (candidate.SourceFileRules[0].Kind, candidate.SourceFileRules[0].SourceId));
        Assert.Equal(
            ("Deny", "ID_DENY_B"),
            (candidate.SourceFileRules[1].Kind, candidate.SourceFileRules[1].SourceId));
        Assert.Equal("ID_ATTR_C", candidate.SourceFileRules[2].SourceId);
        Assert.False(candidate.MayApply);
        Assert.False(candidate.SourceIndependentlyVerified);
        Assert.False(candidate.EffectiveEnforcementKnown);
    }

    /// <summary>Unidentified copied rules must not appear as approved or distinct source rules.</summary>
    /// <param name="node">Test input for the documented contract.</param>
    [Theory]
    [InlineData("<Allow/>")]
    [InlineData("<Deny ID=\"\"/>")]
    [InlineData("<FileAttrib ID=\"unsafe ID\"/>")]
    [InlineData("<Allow ID=\"a/b\"/>")]
    public void MissingOrUnsafeSourceRuleIdentityIsRejected(string node)
    {
        string xml = Header + "<FileRules>" + node + "</FileRules>" + Footer;
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(xml)));
    }

    /// <summary>Duplicate IDs across source Allow and Deny never become separate trusted identities.</summary>
    [Fact]
    public void DuplicateFileRuleIdsAcrossKindsAreRejectedCaseInsensitively()
    {
        string xml = Header + "<FileRules><Allow ID=\"ID_DUP\"/>" +
            "<Deny ID=\"id_dup\"/></FileRules>" + Footer;
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(xml)));
    }

    /// <summary>Source-level UI inventory is capped independently of XML DOM element limits.</summary>
    [Fact]
    public void TooManyUniqueCopiedRuleIdsAreRejected()
    {
        var input = new StringBuilder(Header + "<FileRules>");
        for (int i = 0; i < 1025; i++)
        {
            input.Append("<Allow ID=\"ID_ALLOW_")
                .Append(i.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append("\"/>");
        }

        input.Append("</FileRules>").Append(Footer);
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(input.ToString())));
    }

    /// <summary>Other source policy nodes remain unreviewed, not invented Allow/Deny entries.</summary>
    [Fact]
    public void EmptySourceAndSignerDoNotInventFileRuleIdentities()
    {
        Assert.Empty(ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(Header + Footer)).SourceFileRules);
        string source = Header + "<Signers><Signer ID=\"SIGNER_A\"/></Signers>" + Footer;
        var candidate = ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(source));
        Assert.Empty(candidate.SourceFileRules);
        Assert.Equal(1, candidate.Signers);
    }
}
