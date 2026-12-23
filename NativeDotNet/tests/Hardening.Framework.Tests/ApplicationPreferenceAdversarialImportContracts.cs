// <copyright file="ApplicationPreferenceAdversarialImportContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Fail-closed adversarial input admission for app-only native settings drafts.</summary>
public sealed class ApplicationPreferenceAdversarialImportContracts
{
    /// <summary>Escaped JSON key spelling must not bypass duplicate-property denial.</summary>
    [Fact]
    public void EscapedDuplicatePropertyNameIsRejected()
    {
        string original = ApplicationPreferencePreviewCodec.Export(ApplicationPreferencePreviewCodec.Defaults());
        string poisoned = original.Replace(
            "\"theme\":",
            "\"\\u0074heme\": \"Enterprise Light\", \"theme\":",
            StringComparison.Ordinal);
        Assert.NotEqual(original, poisoned, StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Import(poisoned));
    }

    /// <summary>Settings schema names are exact and case-sensitive even when otherwise plausible.</summary>
    [Fact]
    public void CaseChangedKnownKeyIsRejected()
    {
        string original = ApplicationPreferencePreviewCodec.Export(ApplicationPreferencePreviewCodec.Defaults());
        string poisoned = original.Replace("\"theme\":", "\"Theme\":", StringComparison.Ordinal);
        Assert.NotEqual(original, poisoned, StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Import(poisoned));
    }

    /// <summary>Strict typed importer rejects spoofed, oversized, nested and out-of-schema values.</summary>
    /// <param name="from">Canonical JSON field substring.</param>
    /// <param name="to">Adversarial replacement.</param>
    [Theory]
    [InlineData("\"theme\": \"Refined Indigo\"", "\"theme\": null")]
    [InlineData("\"theme\": \"Refined Indigo\"", "\"theme\": \"Refined\\u0000Indigo\"")]
    [InlineData("\"reportFormat\": \"HTML\"", "\"reportFormat\": {\"value\":\"HTML\"}")]
    [InlineData("\"maxParallelAssessments\": 2", "\"maxParallelAssessments\": 2147483648")]
    [InlineData("\"maxParallelAssessments\": 2", "\"maxParallelAssessments\": 2e0")]
    [InlineData("\"assessmentTimeoutSeconds\": 30", "\"assessmentTimeoutSeconds\": -1")]
    [InlineData("\"schemaVersion\": 1", "\"schemaVersion\": 1e309")]
    [InlineData("\"notificationsEnabled\": false", "\"notificationsEnabled\": true")]
    public void AlteredSettingsCannotGrantUnexpectedAuthority(string from, string to)
    {
        string original = ApplicationPreferencePreviewCodec.Export(ApplicationPreferencePreviewCodec.Defaults());
        string poisoned = original.Replace(from, to, StringComparison.Ordinal);
        Assert.NotEqual(original, poisoned, StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Import(poisoned));
    }
}
