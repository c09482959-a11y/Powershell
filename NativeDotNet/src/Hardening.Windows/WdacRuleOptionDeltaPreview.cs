// <copyright file="WdacRuleOptionDeltaPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Read-only copied WDAC option occurrence comparison, not policy approval.</summary>
/// <param name="Rows">Bounded lexical option count differences.</param>
public sealed record WdacRuleOptionDeltaPreview(IReadOnlyList<WdacRuleOptionDeltaRow> Rows)
{
    /// <summary>Gets a value indicating whether this comparison may deploy policy; always false.</summary>
    public bool MayApply { get; }

    /// <summary>Gets a value indicating whether source publisher provenance was proven; always false.</summary>
    public bool SourceIndependentlyVerified { get; }

    /// <summary>Gets a value indicating whether installed Windows policy was measured; always false.</summary>
    public bool EffectiveEnforcementKnown { get; }

    /// <summary>Gets a value indicating whether WDAC rule semantics were fully compared; always false.</summary>
    public bool RuleSemanticsFullyCompared { get; }
}
