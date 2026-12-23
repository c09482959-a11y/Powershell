// <copyright file="MicrosoftGpoAuditDeltaRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;

/// <summary>One unapproved difference between two source-format Microsoft baseline audit settings.</summary>
/// <param name="SubcategoryId">Original source subcategory GUID.</param>
/// <param name="PreviousSetting">Setting in previous copied source, null when absent.</param>
/// <param name="NextSetting">Setting in newer copied source, null when absent.</param>
/// <param name="Disposition">AddedInNext, RemovedInNext, ChangedValue, LabelChanged or SameValue.</param>
public sealed record MicrosoftGpoAuditDeltaRow(
    Guid SubcategoryId, string? PreviousSetting, string? NextSetting, string Disposition);
