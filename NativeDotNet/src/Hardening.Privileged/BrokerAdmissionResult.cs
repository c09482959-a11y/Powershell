// <copyright file="BrokerAdmissionResult.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Privileged;

/// <summary>Non-authorizing diagnostic returned by the transient native broker's pending trust gate.</summary>
/// <param name="Permitted">Always false until an independently reviewed authorization implementation replaces this gate.</param>
/// <param name="StructurallyValid">Whether the untrusted request has a supported shape, not trusted authority.</param>
/// <param name="Blockers">Fail-closed reasons preventing privileged operations.</param>
public sealed record BrokerAdmissionResult(bool Permitted, bool StructurallyValid, IReadOnlyList<string> Blockers);
