// <copyright file="JournalTransitionWork.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using Microsoft.Coyote.Actors;

/// <summary>Provides an immutable anchor and an engineering-only shared journal fixture.</summary>
/// <param name="destination">Actor receiving the result.</param>
/// <param name="fixture">An isolated journal fixture.</param>
internal sealed class JournalTransitionWork(ActorId destination, JournalFixture fixture) : Event
{
    /// <summary>Gets the immutable actor event payload.</summary>
    internal ActorId Destination { get; } = destination;

    /// <summary>Gets the immutable actor event payload.</summary>
    internal JournalFixture Fixture { get; } = fixture;
}
