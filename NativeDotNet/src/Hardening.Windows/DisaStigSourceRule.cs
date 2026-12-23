// <copyright file="DisaStigSourceRule.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Xml;
using System.Xml.Linq;

/// <summary>Untrusted copied DISA XCCDF source rule; no live policy inference.</summary>
/// <param name="VulnerabilityId">Copied source-only VulnerabilityId value; not effective Windows policy or deployment authority.</param>
/// <param name="RuleId">Copied source-only RuleId value; not effective Windows policy or deployment authority.</param>
/// <param name="Version">Copied source-only Version value; not effective Windows policy or deployment authority.</param>
/// <param name="Severity">Copied source-only Severity value; not effective Windows policy or deployment authority.</param>
/// <param name="Title">Copied source-only Title value; not effective Windows policy or deployment authority.</param>
/// <param name="CheckText">Copied source-only CheckText value; not effective Windows policy or deployment authority.</param>
/// <param name="FixText">Copied source-only FixText value; not effective Windows policy or deployment authority.</param>
public sealed record DisaStigSourceRule(string VulnerabilityId, string RuleId, string Version, string Severity, string Title, string CheckText, string FixText)
{
    /// <summary>Gets the original source rule group title (SRG identity).</summary>
    public string SourceGroupTitle { get; init; } = string.Empty;

    /// <summary>Gets the unmodified original source vulnerability discussion.</summary>
    public string SourceDescription { get; init; } = string.Empty;

    /// <summary>Gets the original XCCDF check-content reference URI, without dereferencing it.</summary>
    public string CheckReferenceHref { get; init; } = string.Empty;

    /// <summary>Gets the original check-content reference name.</summary>
    public string CheckReferenceName { get; init; } = string.Empty;

    /// <summary>Gets the original source fix-reference ID.</summary>
    public string FixReferenceId { get; init; } = string.Empty;

    /// <summary>Gets copied source CCI identifiers without implying policy mappings.</summary>
    public IReadOnlyList<string> CciIdentifiers { get; init; } = Array.Empty<string>();
}
