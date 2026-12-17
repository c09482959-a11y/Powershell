// <copyright file="ScalarPrior.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

/// <summary>Represents the inspection result for a scalar prior value.</summary>
/// <param name="Id">The catalog entry identifier.</param>
/// <param name="Status">The prior inspection status.</param>
/// <param name="Value">The inspected scalar text, if available.</param>
public sealed record ScalarPrior(string Id, PriorStatus Status, string? Value);
