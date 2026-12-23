// <copyright file="ApplicationPreferencePreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>Validated, non-authorizing in-memory application preference draft.</summary>
/// <remarks>Not persisted, activated, or allowed to modify broker, policy, snapshots or host configuration.</remarks>
/// <param name="SchemaVersion">Fixed version of the inert application-preference schema.</param>
/// <param name="Theme">Selected visual theme, without operating-system policy authority.</param>
/// <param name="Density">Requested user-interface density.</param>
/// <param name="ReducedMotion">Whether nonessential UI motion is reduced.</param>
/// <param name="ShowTooltips">Whether informational tooltips are shown.</param>
/// <param name="StartMaximized">Whether the desktop UI starts maximized.</param>
/// <param name="RememberLastPage">Whether the next session may remember the last page.</param>
/// <param name="MaxParallelAssessments">Upper bound for read-only assessments.</param>
/// <param name="AssessmentTimeoutSeconds">Maximum duration of a read-only assessment.</param>
/// <param name="NotificationsEnabled">Whether notifications are enabled; unsupported values are rejected.</param>
/// <param name="ReportFormat">Requested inert export format.</param>
public sealed record ApplicationPreferencePreview(
    int SchemaVersion,
    string Theme,
    string Density,
    bool ReducedMotion,
    bool ShowTooltips,
    bool StartMaximized,
    bool RememberLastPage,
    int MaxParallelAssessments,
    int AssessmentTimeoutSeconds,
    bool NotificationsEnabled,
    string ReportFormat);
