// <copyright file="MicrosoftGpoAuditCandidate.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using Microsoft.VisualBasic.FileIO;

/// <summary>A source-format Microsoft baseline audit rule and its unapproved catalog candidate.</summary>
/// <param name="SubcategoryId">The original audit subcategory identity.</param>
/// <param name="SubcategoryName">The source's human-readable subcategory name.</param>
/// <param name="Setting">The source's numeric security-audit setting.</param>
/// <param name="LocalCatalogId">Tentative original catalog ID, not an approved mapping.</param>
/// <param name="Disposition">Typed candidate, mismatch, unmapped, or source duplicate.</param>
public sealed record MicrosoftGpoAuditCandidate(
    Guid SubcategoryId,
    string SubcategoryName,
    string Setting,
    string? LocalCatalogId,
    string Disposition);
