// <copyright file="DisaStigSourceProfile.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Xml;
using System.Xml.Linq;

/// <summary>Copied DISA profile-selection inventory, not a workstation configuration.</summary>
/// <param name="Id">Copied source-only Id value; not effective Windows policy or deployment authority.</param>
/// <param name="SelectedTrue">Copied source-only SelectedTrue value; not effective Windows policy or deployment authority.</param>
/// <param name="SelectedFalse">Copied source-only SelectedFalse value; not effective Windows policy or deployment authority.</param>
public sealed record DisaStigSourceProfile(string Id, int SelectedTrue, int SelectedFalse)
{
    /// <summary>Gets the original XCCDF source profile display title.</summary>
    public string SourceTitle { get; init; } = string.Empty;

    /// <summary>Gets each original vulnerability group identity selected by this source profile.</summary>
    public IReadOnlyList<string> SelectedVulnerabilityIds { get; init; } = Array.Empty<string>();

    /// <summary>Gets each original vulnerability group identity excluded by this source profile.</summary>
    public IReadOnlyList<string> ExcludedVulnerabilityIds { get; init; } = Array.Empty<string>();
}
