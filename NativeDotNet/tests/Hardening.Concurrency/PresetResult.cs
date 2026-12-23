// <copyright file="PresetResult.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using Microsoft.Coyote.Actors;

/// <summary>Carries selected policy identifiers back to its coordinator.</summary>
/// <param name="preset">The selected preset.</param>
/// <param name="ids">Selected policy identifiers.</param>
internal sealed class PresetResult(Preset preset, HashSet<string> ids) : Event
{
    /// <summary>Gets the message value used by its receiving actor.</summary>
    internal Preset Preset { get; } = preset;

    /// <summary>Gets the message value used by its receiving actor.</summary>
    internal HashSet<string> Ids { get; } = ids;
}
