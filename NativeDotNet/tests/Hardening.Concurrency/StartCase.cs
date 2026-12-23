// <copyright file="StartCase.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using Microsoft.Coyote.Actors;

/// <summary>Starts the Coyote scheduler with an optional detector negative control.</summary>
/// <param name="detectorControl">Whether to inject the negative control.</param>
internal sealed class StartCase(bool detectorControl) : Event
{
    /// <summary>Gets a value indicating whether the negative control is active.</summary>
    internal bool DetectorControl { get; } = detectorControl;
}
