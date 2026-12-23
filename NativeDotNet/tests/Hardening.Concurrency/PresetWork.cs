// <copyright file="PresetWork.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using Microsoft.Coyote.Actors;

/// <summary>Carries a preset selection request from its coordinator.</summary>
/// <param name="owner">Actor receiving this result.</param>
/// <param name="preset">The requested preset.</param>
internal sealed class PresetWork(ActorId owner, Preset preset) : Event
{
    /// <summary>Gets the message value used by its receiving actor.</summary>
    internal ActorId Owner { get; } = owner;

    /// <summary>Gets the message value used by its receiving actor.</summary>
    internal Preset Preset { get; } = preset;
}
