// <copyright file="WdacSourceDeltaRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;

/// <summary>One ID-aligned difference between two copied WDAC XML sources, never host policy evidence.</summary>
/// <param name="RuleId">Copied source ID, not an authenticated Windows policy identity.</param>
/// <param name="PreviousKind">Previous copied Allow/Deny/FileAttrib kind, or null when absent.</param>
/// <param name="NextKind">Next copied Allow/Deny/FileAttrib kind, or null when absent.</param>
/// <param name="Disposition">Added, Removed, KindChanged, SourceXmlChanged or SameSourceKind (lexical source only).</param>
public sealed record WdacSourceDeltaRow(
    string RuleId, string? PreviousKind, string? NextKind, string Disposition);
