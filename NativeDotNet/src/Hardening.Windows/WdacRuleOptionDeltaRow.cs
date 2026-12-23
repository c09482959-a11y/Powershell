// <copyright file="WdacRuleOptionDeltaRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Bounded copied WDAC rule-option occurrence difference; never effective policy.</summary>
/// <param name="CopiedText">One copied source option, without policy validation or authority.</param>
/// <param name="PreviousOccurrences">Occurrences in the earlier copied source.</param>
/// <param name="NextOccurrences">Occurrences in the later copied source.</param>
/// <param name="Disposition">Copied lexical comparison, not policy semantics.</param>
public sealed record WdacRuleOptionDeltaRow(
    string CopiedText,
    int PreviousOccurrences,
    int NextOccurrences,
    string Disposition);
