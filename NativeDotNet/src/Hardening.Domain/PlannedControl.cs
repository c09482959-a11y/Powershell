// <copyright file="PlannedControl.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Describes a selection reconciliation classification, not authorization to change policy.</summary>
/// <param name="Id">The catalog control identifier.</param>
/// <param name="Disposition">The relationship between selected and previously managed state.</param>
public sealed record PlannedControl(string Id, PlannedDisposition Disposition);
