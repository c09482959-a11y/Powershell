// <copyright file="MicrosoftGpoAuditDeltaPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;

/// <summary>Bounded, non-authorizing source-to-source comparison, never host compliance.</summary>
/// <param name="Rows">Independent source GUID comparisons.</param>
public sealed record MicrosoftGpoAuditDeltaPreview(IReadOnlyList<MicrosoftGpoAuditDeltaRow> Rows)
{
    /// <summary>Gets a value indicating whether MayApply is true; Source comparisons never authorize installation or policy writes.</summary>
    public bool MayApply { get; }

    /// <summary>Gets a value indicating whether SourceIndependentlyVerified is true; Comparison of two copied inputs does not authenticate either source.</summary>
    public bool SourceIndependentlyVerified { get; }

    /// <summary>Gets a value indicating whether EffectiveComplianceKnown is true; No effective local Windows policy is inspected by copied-source comparison.</summary>
    public bool EffectiveComplianceKnown { get; }
}
