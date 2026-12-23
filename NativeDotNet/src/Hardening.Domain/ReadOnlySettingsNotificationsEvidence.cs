// <copyright file="ReadOnlySettingsNotificationsEvidence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;

/// <summary>Source-authenticated native read-only notification capability report; never activates delivery.</summary>
public static class ReadOnlySettingsNotificationsEvidence
{
    /// <summary>Reports original catalog identity and explicitly disabled notification channels.</summary>
    /// <param name="catalog">The exact unmodified original 342-control security catalog.</param>
    /// <returns>Non-authorizing event-log and notification feature boundary.</returns>
    public static IReadOnlyList<string> Read(IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        IReadOnlyList<CatalogEntry> pending = RuleQualificationRegistry.Nonqualified(catalog);
        return Array.AsReadOnly<string>([
            "Notifications — native source-backed read-only capabilities; no notification delivery.",
            "Original security controls=" + catalog.Count.ToString(CultureInfo.InvariantCulture) +
                "; individually admitted=" + (catalog.Count - pending.Count).ToString(CultureInfo.InvariantCulture) +
                "; pending or prohibited=" + pending.Count.ToString(CultureInfo.InvariantCulture) + ".",
            "Event Logs: Unknown (not requested). The user may inspect bounded classic log record counts; no event entries are read.",
            "Notification transport enabled: No. Email, toast, webhook and remote delivery are not configured or authorized.",
            "Automatic notifications, scheduled assessments, Start with Windows and background event collection: Disabled.",
            "Event-log retention, effective auditing and host compliance: Unknown; record totals are not a compliance result.",
            "Persistent Save, notification emission, scheduled tasks, Apply and Reset to Windows Defaults remain blocked.",
        ]);
    }
}
