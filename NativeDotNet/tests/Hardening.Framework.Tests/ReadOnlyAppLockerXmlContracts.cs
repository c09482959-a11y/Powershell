// <copyright file="ReadOnlyAppLockerXmlContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Untrusted AppLocker policy XML never grants execution or source authenticity.</summary>
public sealed class ReadOnlyAppLockerXmlContracts
{
    private const string Begin = "<AppLockerPolicy Version=\"1\">";
    private const string End = "</AppLockerPolicy>";
    private const string Rule = "<FilePathRule Id=\"11111111-1111-4111-8111-111111111111\" Action=\"Allow\" />";

    /// <summary>Counts copied rules and desired XML modes without making enforcement claims.</summary>
    [Fact]
    public void CopiedXmlHasBoundedNonAuthorizingRuleCounts()
    {
        byte[] bytes = Encoding.UTF8.GetBytes(Begin +
            "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\">" + Rule + "</RuleCollection>" +
            "<RuleCollection Type=\"Dll\" EnforcementMode=\"AuditOnly\" />" + End);
        AppLockerXmlPreview result = ReadOnlyAppLockerXmlPreview.Parse(bytes);
        Assert.Equal("1", result.SourceVersion);
        Assert.Equal(2, result.Collections.Count);
        Assert.Equal("Exe", result.Collections[0].Type);
        Assert.Equal("Enabled", result.Collections[0].RequestedMode);
        Assert.Equal(1, result.Collections[0].AllowRuleCount);
        Assert.Equal(0, result.Collections[0].DenyRuleCount);
        Assert.Equal("AuditOnly", result.Collections[1].RequestedMode);
        Assert.False(result.MayApply);
        Assert.False(result.EffectiveEnforcementKnown);
        Assert.False(result.SourceIndependentlyVerified);
    }

    /// <summary>External entity expansion is prohibited, even when the target is locally readable.</summary>
    [Fact]
    public void DangerousDtdIsRejected()
    {
        string source = "<!DOCTYPE AppLockerPolicy [<!ENTITY secret SYSTEM \"file:///C:/Windows/win.ini\">]>" +
            Begin + "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\">" +
            "<FilePathRule Id=\"11111111-1111-4111-8111-111111111111\" Action=\"&secret;\" />" +
            "</RuleCollection>" + End;
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(source)));
    }

    /// <summary>Wrong document family is not interpreted as an AppLocker source.</summary>
    /// <param name="input">Test input for the documented contract.</param>
    [Theory]
    [InlineData("<AppLockerPolicy />")]
    [InlineData("<AppLockerPolicy Version=\"2\" />")]
    [InlineData("<AppLockerPolicy xmlns=\"urn:foreign\" Version=\"1\" />")]
    public void InvalidRootAndVersionAreRejected(string input) =>
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(input)));

    /// <summary>Pinned upstream empty policy is valid XML but proves no effective security state.</summary>
    [Fact]
    public void UpstreamEmptyPolicyIsAcceptedWithoutEnforcementClaim()
    {
        AppLockerXmlPreview empty = ReadOnlyAppLockerXmlPreview.Parse(
            Encoding.UTF8.GetBytes("<AppLockerPolicy Version=\"1\" />"));
        Assert.Empty(empty.Collections);
        Assert.False(empty.MayApply);
        Assert.False(empty.EffectiveEnforcementKnown);
        Assert.False(empty.SourceIndependentlyVerified);
    }

    /// <summary>ManagedInstaller and extension metadata remain copied source, not applied controls.</summary>
    [Fact]
    public void ManagedInstallerWithUpstreamExtensionsIsCountedButNotValidated()
    {
        string xml = Begin + "<RuleCollection Type=\"ManagedInstaller\" EnforcementMode=\"AuditOnly\">" +
            Rule + "<RuleCollectionExtensions><ThresholdExtensions><Services EnforcementMode=\"Enabled\" />" +
            "</ThresholdExtensions><RedstoneExtensions><SystemApps Allow=\"Enabled\" />" +
            "</RedstoneExtensions></RuleCollectionExtensions></RuleCollection>" + End;
        AppLockerXmlPreview result = ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(xml));
        AppLockerXmlCollectionPreview group = Assert.Single(result.Collections);
        Assert.Equal("ManagedInstaller", group.Type);
        Assert.Equal("AuditOnly", group.RequestedMode);
        Assert.Equal(1, group.AllowRuleCount);
        Assert.Equal(0, group.DenyRuleCount);
        Assert.Equal(1, group.UnreviewedExtensions);
        Assert.False(result.MayApply);
        Assert.False(result.EffectiveEnforcementKnown);
    }

    /// <summary>Duplicate extension containers cannot conceal ambiguous upstream metadata.</summary>
    [Fact]
    public void DuplicateOpaqueExtensionsAreRejected()
    {
        string xml = Begin + "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\">" +
            "<RuleCollectionExtensions/><RuleCollectionExtensions/></RuleCollection>" + End;
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(xml)));
    }

    /// <summary>Absent collection enforcement in the pinned XSD is unspecified, not enabled.</summary>
    [Fact]
    public void OptionalEnforcementModeRemainsUnknown()
    {
        AppLockerXmlPreview item = ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
            Begin + "<RuleCollection Type=\"Exe\" />" + End));
        Assert.Equal("Unspecified", Assert.Single(item.Collections).RequestedMode);
        Assert.False(item.EffectiveEnforcementKnown);
    }

    /// <summary>Top-level policy extensions require further review, even when the copied XML parses.</summary>
    [Fact]
    public void TopLevelPolicyExtensionsAreOpaqueAndNotApplied()
    {
        AppLockerXmlPreview item = ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
            Begin + "<PolicyExtensions><ThresholdExtensions /></PolicyExtensions>" + End));
        Assert.Empty(item.Collections);
        Assert.Equal(1, item.UnreviewedPolicyExtensions);
        Assert.False(item.MayApply);
    }

    /// <summary>Duplicate root extensions are rejected as ambiguous copied evidence.</summary>
    [Fact]
    public void DuplicateTopLevelExtensionsAreRejected()
    {
        string xml = Begin + "<PolicyExtensions/><PolicyExtensions/>" + End;
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(xml)));
    }

    /// <summary>Unknown/missing categories are unqualified, not silently treated as empty.</summary>
    /// <param name="kind">Test input for the documented contract.</param>
    [Theory]
    [InlineData("Unknown")]
    [InlineData("")]
    public void UnknownCategoryIsRejected(string kind) =>
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
                Begin + "<RuleCollection Type=\"" + kind + "\" EnforcementMode=\"Enabled\" />" + End)));

    /// <summary>Unsupported mode claims never become evidence of enforcement.</summary>
    [Fact]
    public void UnsupportedModeIsRejected() =>
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
                Begin + "<RuleCollection Type=\"Exe\" EnforcementMode=\"Unknown\" />" + End)));

    /// <summary>Duplicate category would otherwise double count rules and must be rejected.</summary>
    [Fact]
    public void DuplicateCollectionIsRejected() =>
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
                Begin + "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\" />" +
                "<RuleCollection Type=\"Exe\" EnforcementMode=\"AuditOnly\" />" + End)));

    /// <summary>A reused GUID across categories cannot impersonate two independent rules.</summary>
    [Fact]
    public void DuplicateRuleIdentityIsRejected() =>
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
                Begin + "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\">" + Rule + Rule +
                "</RuleCollection>" + End)));

    /// <summary>Source-only rule count requires an explicit action, not an inferred Allow.</summary>
    [Fact]
    public void InvalidActionIsRejected() =>
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
                Begin + "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\">" +
                "<FilePathRule Id=\"11111111-1111-4111-8111-111111111111\" Action=\"Execute\" />" +
                "</RuleCollection>" + End)));

    /// <summary>XML input must be bounded before creating an in-memory DOM.</summary>
    [Fact]
    public void OversizedBytesAndEmptyInputAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(new byte[1_000_001]));
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(ReadOnlyMemory<byte>.Empty));
    }

    /// <summary>Unknown rule families are not silently skipped from source counts.</summary>
    [Fact]
    public void UnknownRuleKindIsRejected() =>
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
                Begin + "<RuleCollection Type=\"Exe\" EnforcementMode=\"Enabled\">" +
                "<UnreviewedRule Id=\"11111111-1111-4111-8111-111111111111\" Action=\"Allow\" />" +
                "</RuleCollection>" + End)));

    /// <summary>Source-order individual rule GUIDs, kinds, categories and actions remain visible.</summary>
    [Fact]
    public void RuleLevelEvidenceIncludesIdentityCategoryAndActionWithoutAuthorization()
    {
        string second = "<FileHashRule Id=\"22222222-2222-4222-8222-222222222222\" Action=\"Deny\" />";
        var source = ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
            Begin + "<RuleCollection Type=\"Exe\" EnforcementMode=\"AuditOnly\">" +
            Rule + second + "</RuleCollection>" + End));
        Assert.Equal(2, source.SourceRules.Count);
        Assert.Equal("11111111-1111-4111-8111-111111111111", source.SourceRules[0].RuleId);
        Assert.Equal("FilePathRule", source.SourceRules[0].RuleKind);
        Assert.Equal("Exe", source.SourceRules[0].CollectionType);
        Assert.Equal("Allow", source.SourceRules[0].RequestedAction);
        Assert.Equal("22222222-2222-4222-8222-222222222222", source.SourceRules[1].RuleId);
        Assert.Equal("Deny", source.SourceRules[1].RequestedAction);
        Assert.Equal("FileHashRule", source.SourceRules[1].RuleKind);
        Assert.False(source.MayApply);
        Assert.False(source.EffectiveEnforcementKnown);
        Assert.False(source.SourceIndependentlyVerified);
    }

    /// <summary>Bounded individual rule display must reject giant copied rule sets.</summary>
    [Fact]
    public void MoreThan1024UniqueSourceRulesFailClosed()
    {
        var builder = new StringBuilder(Begin + "<RuleCollection Type=\"Exe\" EnforcementMode=\"AuditOnly\">");
        for (int index = 0; index < 1025; index++)
        {
            builder.Append("<FilePathRule Id=\"")
                .Append(Guid.NewGuid().ToString("D"))
                .Append("\" Action=\"Allow\" />");
        }

        builder.Append("</RuleCollection>").Append(End);
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(builder.ToString())));
    }

    /// <summary>Opaque metadata is never mistaken for a rule and empty policies have no invented rules.</summary>
    [Fact]
    public void ExtensionsAndEmptyPolicyCannotInventRuleIdentities()
    {
        var source = ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
            Begin + "<PolicyExtensions><ThresholdExtensions/></PolicyExtensions>" +
            "<RuleCollection Type=\"Exe\"><RuleCollectionExtensions/>" +
            Rule + "</RuleCollection>" + End));
        Assert.Single(source.SourceRules);
        Assert.Empty(ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
            "<AppLockerPolicy Version=\"1\" />")).SourceRules);
    }
}
