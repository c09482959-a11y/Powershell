// <copyright file="LegacyPreferenceMigrationSnapshot.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Bounded read-only consistency evidence only; not authenticated source provenance or permission to migrate.
/// </summary>
/// <param name="Draft">The validated inert preference draft from the unchanged source.</param>
/// <param name="SourceSha256">Exact fingerprint of the inspected original plaintext source.</param>
/// <param name="SourceBytes">The bounded source length used for consistency checks.</param>
public sealed record LegacyPreferenceMigrationSnapshot(
    ApplicationPreferencePreview Draft, string SourceSha256, int SourceBytes);
