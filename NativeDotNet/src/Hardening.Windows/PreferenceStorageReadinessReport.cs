// <copyright file="PreferenceStorageReadinessReport.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Read-only status for the exact three current-user application-preference custody checks.</summary>
/// <param name="AllArtifactsReviewed">True only when the existing folder, settings file and lock file each pass their separate preflight.</param>
/// <param name="PersistenceAuthorized">Always false: this inspection is never authorization to save settings.</param>
/// <param name="Status">The fail-closed status and remaining limitation.</param>
public sealed record PreferenceStorageReadinessReport(
    bool AllArtifactsReviewed, bool PersistenceAuthorized, string Status);
