// <copyright file="MicrosoftGpoRegistryCandidate.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;

/// <summary>One raw GPO registry value and its non-authorizing comparison with the 342-control catalog.</summary>
/// <param name="RegistryKey">Original registry policy key, without normalization or rewriting.</param>
/// <param name="ValueName">Original registry policy value name.</param>
/// <param name="Scope">Exact Computer/User scope supplied from the GPO package path.</param>
/// <param name="RegistryType">Original registry value type.</param>
/// <param name="SourceValue">Bounded, typed value or explicit unsupported format.</param>
/// <param name="LocalId">Tentative catalog ID, never an approved mapping.</param>
/// <param name="Disposition">Exact typed candidate, value mismatch, unknown, or ambiguity.</param>
public sealed record MicrosoftGpoRegistryCandidate(
    string RegistryKey,
    string ValueName,
    string Scope,
    uint RegistryType,
    string SourceValue,
    string? LocalId,
    string Disposition);
