// <copyright file="RecoveryDisposition.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

/// <summary>Identifies the reported comparison of current evidence against recorded recovery-step digests.</summary>
public enum RecoveryDisposition
{
    /// <summary>The comparison could not establish a disposition.</summary>
    Unknown,

    /// <summary>The observed evidence matches the captured digest.</summary>
    MatchesCaptured,

    /// <summary>The observed evidence matches the desired digest.</summary>
    MatchesDesired,

    /// <summary>The observed evidence matches both recorded digests.</summary>
    Both,

    /// <summary>The observed evidence matches neither recorded digest.</summary>
    Diverged,
}
