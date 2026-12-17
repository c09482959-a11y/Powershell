// <copyright file="MutationEnvelope.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Privileged;

/// <summary>
/// Untrusted, non-executable policy operation intent. This type cannot represent
/// policy value overrides, arbitrary executables, elevation or write authority.
/// </summary>
/// <param name="OperationId">Untrusted correlation identifier, not an authorization credential.</param>
/// <param name="Action">Only Apply or Restore is a valid declared operation.</param>
/// <param name="CatalogHash">Exact embedded catalog hash claimed by the caller.</param>
/// <param name="ControlIds">Untrusted requested controls in original catalog order.</param>
public sealed record MutationEnvelope(
    Guid OperationId,
    string? Action,
    string? CatalogHash,
    IReadOnlyList<string>? ControlIds);
