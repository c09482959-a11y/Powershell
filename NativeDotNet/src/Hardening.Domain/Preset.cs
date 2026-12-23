// <copyright file="Preset.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Identifies a cumulative automatic selection tier.</summary>
public enum Preset
{
    /// <summary>Includes eligible minimum-tier controls.</summary>
    Minimum,

    /// <summary>Includes eligible minimum and medium-tier controls.</summary>
    Medium,

    /// <summary>Includes all eligible tiers except custom-only controls.</summary>
    Maximal,
}
