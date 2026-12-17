// <copyright file="RegistryPolObservedState.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Application;

/// <summary>
/// Describes an untrusted, read-only comparison with simulated policy transaction states.
/// No value from this enumeration grants permission to apply or restore Windows policy.
/// </summary>
public enum RegistryPolObservedState
{
    /// <summary>No usable or bounded observed policy bytes were provided.</summary>
    Unknown,

    /// <summary>The observed policy exactly matches the in-memory original bytes.</summary>
    MatchesCaptured,

    /// <summary>The observed policy exactly matches the complete in-memory proposal.</summary>
    MatchesProposed,

    /// <summary>The original and final candidate are byte-identical and both match the observation.</summary>
    MatchesBoth,

    /// <summary>The observed digest matches a recorded intermediate proposal step.</summary>
    MatchesIntermediate,

    /// <summary>The observation does not match any recorded transaction state.</summary>
    Diverged,
}
