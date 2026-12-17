// <copyright file="MutationInspection.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Privileged;

/// <summary>
/// Structural-only diagnostics for untrusted intent, never an authorization or
/// a decision permitting policy application, elevation, or restore.
/// </summary>
/// <param name="StructurallyValid">Whether the untrusted request has a permitted shape.</param>
/// <param name="Blockers">The independent release and authority prerequisites still missing.</param>
public sealed record MutationInspection(bool StructurallyValid, IReadOnlyList<string> Blockers);
