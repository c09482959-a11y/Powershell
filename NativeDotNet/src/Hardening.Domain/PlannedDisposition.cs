// <copyright file="PlannedDisposition.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Identifies a control relationship in selection reconciliation.</summary>
public enum PlannedDisposition
{
    /// <summary>Selected now but absent from the known managed identifier set.</summary>
    NewlySelected,

    /// <summary>Selected now and present in the known managed identifier set.</summary>
    PreviouslyManagedSelected,

    /// <summary>Previously managed but no longer selected; a recoverable prior value is not implied.</summary>
    RestorePreviouslyManaged,
}
