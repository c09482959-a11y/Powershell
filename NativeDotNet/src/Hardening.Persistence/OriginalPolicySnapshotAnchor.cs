// <copyright file="OriginalPolicySnapshotAnchor.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

/// <summary>
/// An immutable digest receipt for an original encrypted policy snapshot. The receipt is
/// evidence only until the caller protects its storage and non-replayable generation.
/// </summary>
/// <param name="OperationId">The independently captured journal operation identity.</param>
/// <param name="Generation">The initial generation associated with the immutable original.</param>
/// <param name="EnvelopeSha256">The exact ciphertext envelope digest for external admission.</param>
public sealed record OriginalPolicySnapshotAnchor(
    Guid OperationId,
    ulong Generation,
    string? EnvelopeSha256);
