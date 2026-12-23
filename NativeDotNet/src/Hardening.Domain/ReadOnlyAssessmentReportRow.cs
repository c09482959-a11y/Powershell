// <copyright file="ReadOnlyAssessmentReportRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;
using System.Net;
using System.Text;

/// <summary>A non-authorizing bounded read-only source row, not a security-compliance conclusion.</summary>
/// <param name="Id">Source-bound control identity.</param>
/// <param name="Label">Original human-readable control label.</param>
/// <param name="ObservationState">Read-only observation or explicitly unknown state.</param>
/// <param name="EvidenceReference">Optional untrusted observation reference; never policy authority.</param>
public sealed record ReadOnlyAssessmentReportRow(
    string Id,
    string Label,
    string ObservationState,
    string? EvidenceReference);
