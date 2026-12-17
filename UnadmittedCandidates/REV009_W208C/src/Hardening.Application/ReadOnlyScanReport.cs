// <copyright file="ReadOnlyScanReport.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Application;

/// <summary>Contains a complete read-only scan snapshot, not an executable policy plan.</summary>
/// <param name="Items">Rows in immutable admitted catalog order.</param>
/// <param name="PolicyKnownCount">The number of policy readings that were known.</param>
/// <param name="LiveKnownCount">The number of live readings that were known.</param>
public sealed record ReadOnlyScanReport(IReadOnlyList<ReadOnlyScanItem> Items, int PolicyKnownCount, int LiveKnownCount);
