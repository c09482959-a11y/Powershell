// <copyright file="JournalTransitionResult.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using Microsoft.Coyote.Actors;

/// <summary>Returns the observed decision and immutable anchor after one transition attempt.</summary>
/// <param name="accepted">Whether the operation was admitted.</param>
/// <param name="anchor">The admitted journal anchor, if any.</param>
internal sealed class JournalTransitionResult(bool accepted, JournalAnchor? anchor) : Event
{
    /// <summary>Gets a value indicating whether the synthetic detector fault is enabled.</summary>
    internal bool Accepted { get; } = accepted;

    /// <summary>Gets the immutable actor event payload.</summary>
    internal JournalAnchor? Anchor { get; } = anchor;
}
