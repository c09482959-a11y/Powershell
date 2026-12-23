// <copyright file="JournalStartCase.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using Microsoft.Coyote.Actors;

/// <summary>Starts an actor-scheduled journal persistence admission experiment.</summary>
/// <param name="injectDetectorFault">Whether to intentionally trigger the detector.</param>
internal sealed class JournalStartCase(bool injectDetectorFault) : Event
{
    /// <summary>Gets a value indicating whether the synthetic detector fault is enabled.</summary>
    internal bool InjectDetectorFault { get; } = injectDetectorFault;
}
