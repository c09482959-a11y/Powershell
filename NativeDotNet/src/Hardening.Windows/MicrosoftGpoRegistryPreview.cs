// <copyright file="MicrosoftGpoRegistryPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;

/// <summary>Source-format parse evidence; no independent source admission or mutation authority.</summary>
/// <param name="Records">Immutable source-order policy values, including unqualified records.</param>
public sealed record MicrosoftGpoRegistryPreview(IReadOnlyList<MicrosoftGpoRegistryCandidate> Records)
{
    /// <summary>Gets a value indicating whether Windows policies may be applied; always false.</summary>
    public bool MayApply { get; }

    /// <summary>Gets a value indicating whether the source has independently been admitted; always false.</summary>
    public bool SourceIndependentlyVerified { get; }
}
