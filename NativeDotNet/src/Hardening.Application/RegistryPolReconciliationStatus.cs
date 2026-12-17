// <copyright file="RegistryPolReconciliationStatus.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Application;

/// <summary>
/// Describes only untrusted recovery observations. These classifications cannot authorize
/// restoration or application of Windows policy.
/// </summary>
public enum RegistryPolReconciliationStatus
{
    /// <summary>No bounded policy observation is available.</summary>
    Unavailable,

    /// <summary>Observed policy differs from the recorded transaction states.</summary>
    Diverged,

    /// <summary>Original and proposed policy bytes coincide, so state alone is ambiguous.</summary>
    AmbiguousNoOp,

    /// <summary>The original is observed and all journal steps remain captured.</summary>
    OriginalUnchanged,

    /// <summary>The original is observed despite journal progress.</summary>
    OriginalAfterProgress,

    /// <summary>Proposed bytes are observed but no commit is recorded.</summary>
    ProposedWithoutCommit,

    /// <summary>A reported commit coincides with the proposed bytes.</summary>
    ReportedCommitMatchesProposal,

    /// <summary>A reported commit contradicts the observed bytes.</summary>
    ReportedCommitContradicted,

    /// <summary>Intermediate bytes match one recorded verified prefix boundary.</summary>
    MatchesVerifiedBoundary,

    /// <summary>An intermediate observation is ahead of recorded verification.</summary>
    JournalBehindObservation,

    /// <summary>Journal verification is ahead of the observed intermediate bytes.</summary>
    JournalAheadOfObservation,

    /// <summary>Intermediate bytes correspond to multiple indistinguishable recorded steps.</summary>
    AmbiguousIntermediate,
}
