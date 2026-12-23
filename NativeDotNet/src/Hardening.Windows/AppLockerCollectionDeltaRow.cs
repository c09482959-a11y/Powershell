// <copyright file="AppLockerCollectionDeltaRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>One copied AppLocker collection metadata comparison, never observed host policy.</summary>
/// <param name="Type">Case-sensitive copied AppLocker collection type.</param>
/// <param name="Previous">Previous copied collection metadata, if present.</param>
/// <param name="Next">Next copied collection metadata, if present.</param>
/// <param name="RequestedModeChanged">Whether two present copied collections request different modes.</param>
/// <param name="RuleCountsChanged">Whether two present copied collections count different Allow/Deny rules.</param>
/// <param name="OpaqueExtensionCountChanged">Whether two present copied collections contain different opaque-extension counts.</param>
public sealed record AppLockerCollectionDeltaRow(
    string Type,
    AppLockerXmlCollectionPreview? Previous,
    AppLockerXmlCollectionPreview? Next,
    bool RequestedModeChanged,
    bool RuleCountsChanged,
    bool OpaqueExtensionCountChanged);
