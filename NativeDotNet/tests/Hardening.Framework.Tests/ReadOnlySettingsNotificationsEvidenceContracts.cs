// <copyright file="ReadOnlySettingsNotificationsEvidenceContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Read-only Settings notification non-authorization contract tests.</summary>
public sealed class ReadOnlySettingsNotificationsEvidenceContracts
{
    /// <summary>Exact original identity is required; no historical controls automatically admitted.</summary>
    [Fact]
    public void OriginalCatalogMustRemainUnadmitted()
    {
        var result = ReadOnlySettingsNotificationsEvidence.Read(Catalog.LoadEmbedded());
        Assert.Equal(7, result.Count);
        Assert.Contains("Original security controls=342", result[1], StringComparison.Ordinal);
        Assert.Contains("individually admitted=0", result[1], StringComparison.Ordinal);
        Assert.Contains("pending or prohibited=342", result[1], StringComparison.Ordinal);
    }

    /// <summary>Entering Notifications must not run a live event-log scan.</summary>
    [Fact]
    public void UserMustOptInToReadingOnlyRecordCounts()
    {
        var result = ReadOnlySettingsNotificationsEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("Event Logs: Unknown (not requested)", result[2], StringComparison.Ordinal);
        Assert.Contains("no event entries are read", result[2], StringComparison.Ordinal);
    }

    /// <summary>Notifications never authorize a channel.</summary>
    [Fact]
    public void DeliveryTransportMustRemainDenied()
    {
        var result = ReadOnlySettingsNotificationsEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("Notification transport enabled: No", result[3], StringComparison.Ordinal);
        Assert.Contains("not configured or authorized", result[3], StringComparison.Ordinal);
    }

    /// <summary>Background triggers cannot be inferred from page navigation.</summary>
    [Fact]
    public void ScheduledAndBackgroundWorkMustRemainDisabled()
    {
        var result = ReadOnlySettingsNotificationsEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("Start with Windows", result[4], StringComparison.Ordinal);
        Assert.Contains("background event collection: Disabled", result[4], StringComparison.Ordinal);
    }

    /// <summary>Event-log counts must never be called Windows hardening compliance proof.</summary>
    [Fact]
    public void RecordCountIsNotComplianceOrEffectiveAuditEvidence()
    {
        var result = ReadOnlySettingsNotificationsEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("host compliance: Unknown", result[5], StringComparison.Ordinal);
        Assert.Contains("not a compliance result", result[5], StringComparison.Ordinal);
    }

    /// <summary>Neither Settings nor notifications are authorized to perform host mutations.</summary>
    [Fact]
    public void ProtectedStorageAndPolicyMutationsRemainDenied()
    {
        var result = ReadOnlySettingsNotificationsEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("Persistent Save, notification emission", result[6], StringComparison.Ordinal);
        Assert.Contains("Apply and Reset to Windows Defaults remain blocked", result[6], StringComparison.Ordinal);
    }

    /// <summary>Missing original security source cannot be treated as a valid empty catalog.</summary>
    [Fact]
    public void MissingOriginalCatalogRejected()
    {
        Assert.Throws<ArgumentNullException>(() =>
            ReadOnlySettingsNotificationsEvidence.Read(null!));
    }

    /// <summary>Source mutation must trigger original catalog validation.</summary>
    /// <param name="retained">Number of controls retained in an incomplete catalog.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(12)]
    [InlineData(341)]
    public void IncompleteOriginalCatalogRejected(int retained)
    {
        var original = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlySettingsNotificationsEvidence.Read(original.Take(retained).ToArray()));
    }
}
