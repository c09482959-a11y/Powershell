// <copyright file="PriorStatus.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

/// <summary>Identifies the outcome of prior-value inspection.</summary>
public enum PriorStatus
{
    /// <summary>The scalar prior value was inspected.</summary>
    ScalarInspected,

    /// <summary>The recorded prior value is empty or absent.</summary>
    EmptyOrAbsent,

    /// <summary>Inspection is deferred.</summary>
    Deferred,

    /// <summary>A recorded security principal remains unresolved.</summary>
    UnresolvedPrincipal,
}
