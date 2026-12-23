// <copyright file="ApplicationPreferencePreviewCodecContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>REV018 in-memory settings schema is typed, bounded and strictly fail-closed.</summary>
public sealed class ApplicationPreferencePreviewCodecContracts
{
    /// <summary>Defaults are valid, immutable and have no activation side effects.</summary>
    [Fact]
    public void SafeDefaultsRoundTripWithoutPersistence()
    {
        ApplicationPreferencePreview defaults = ApplicationPreferencePreviewCodec.Defaults();
        string json = ApplicationPreferencePreviewCodec.Export(defaults);
        Assert.Equal(defaults, ApplicationPreferencePreviewCodec.Import(json));
        Assert.Contains("\"startMaximized\": true", json, StringComparison.Ordinal);
        Assert.Contains("\"notificationsEnabled\": false", json, StringComparison.Ordinal);
        Assert.DoesNotContain("WindowsSecurityPolicy", json, StringComparison.Ordinal);
    }

    /// <summary>Both approved visual palettes are valid draft-only choices.</summary>
    /// <param name="theme">Test input for the documented contract.</param>
    [Theory]
    [InlineData("Refined Indigo")]
    [InlineData("Enterprise Light")]
    public void AllowedAppearanceThemesAreTypedDrafts(string theme)
    {
        var draft = ApplicationPreferencePreviewCodec.Defaults() with { Theme = theme };
        Assert.Equal(theme, ApplicationPreferencePreviewCodec.Import(ApplicationPreferencePreviewCodec.Export(draft)).Theme);
    }

    /// <summary>Missing, array and JSON scalar roots are invalid.</summary>
    /// <param name="raw">Test input for the documented contract.</param>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("42")]
    [InlineData("{}")]
    [InlineData("{")]
    public void MissingMalformedOrNonObjectInputsFailClosed(string? raw)
    {
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Import(raw));
    }

    /// <summary>Every duplicate or unapproved JSON property is rejected before decoding.</summary>
    [Fact]
    public void DuplicateAndUnknownPropertiesAreDenied()
    {
        string json = ApplicationPreferencePreviewCodec.Export(ApplicationPreferencePreviewCodec.Defaults());
        string duplicate = json.Replace("\"theme\":", "\"theme\":\"Refined Indigo\",\"theme\":", StringComparison.Ordinal);
        string unknown = json.Replace("{", "{\"policyApply\":true,", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Import(duplicate));
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Import(unknown));
    }

    /// <summary>Unsupported themes, dimensions and report formats cannot be imported.</summary>
    /// <param name="property">The property input provided to UnsupportedStringPreferencesFailClosed for isolated contract validation.</param>
    /// <param name="value">The value input provided to UnsupportedStringPreferencesFailClosed for isolated contract validation.</param>
    [Theory]
    [InlineData("theme", "Untrusted")]
    [InlineData("density", "Huge")]
    [InlineData("reportFormat", "PowerShell")]
    public void UnsupportedStringPreferencesFailClosed(string property, string value)
    {
        ApplicationPreferencePreview defaults = ApplicationPreferencePreviewCodec.Defaults();
        string oldJson = ApplicationPreferencePreviewCodec.Export(defaults);
        string original = property switch
        {
            "theme" => "\"theme\": \"Refined Indigo\"",
            "density" => "\"density\": \"Comfortable\"",
            _ => "\"reportFormat\": \"HTML\"",
        };
        string changed = oldJson.Replace(original, "\"" + property + "\": \"" + value + "\"", StringComparison.Ordinal);
        Assert.NotEqual(oldJson, changed, StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Import(changed));
    }

    /// <summary>Bad schema, assessment concurrency and timeouts are invalid.</summary>
    /// <param name="version">The version input provided to BoundedNumericSettingsRejectOutOfRange for isolated contract validation.</param>
    /// <param name="workers">The workers input provided to BoundedNumericSettingsRejectOutOfRange for isolated contract validation.</param>
    /// <param name="timeout">The timeout input provided to BoundedNumericSettingsRejectOutOfRange for isolated contract validation.</param>
    [Theory]
    [InlineData(0, 2, 30)]
    [InlineData(2, 2, 30)]
    [InlineData(1, 0, 30)]
    [InlineData(1, 5, 30)]
    [InlineData(1, 2, 4)]
    [InlineData(1, 2, 301)]
    public void BoundedNumericSettingsRejectOutOfRange(int version, int workers, int timeout)
    {
        var candidate = ApplicationPreferencePreviewCodec.Defaults() with
        {
            SchemaVersion = version,
            MaxParallelAssessments = workers,
            AssessmentTimeoutSeconds = timeout,
        };
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Export(candidate));
    }

    /// <summary>Until a notification backend is qualified, opt-in remains fail-closed.</summary>
    [Fact]
    public void UnqualifiedNotificationTransportCannotBeEnabledByImport()
    {
        var draft = ApplicationPreferencePreviewCodec.Defaults() with { NotificationsEnabled = true };
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Export(draft));
    }

    /// <summary>Inputs with excessive byte-adjacent text cannot exhaust decoder memory.</summary>
    [Fact]
    public void OversizedInputIsRejected()
    {
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Import(
            new string('x', 4097)));
    }

    /// <summary>Type confusion and JSON comments fail closed.</summary>
    [Fact]
    public void WrongTypesAndCommentsAreRejected()
    {
        string json = ApplicationPreferencePreviewCodec.Export(ApplicationPreferencePreviewCodec.Defaults());
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Import(
            json.Replace("\"maxParallelAssessments\": 2", "\"maxParallelAssessments\": \"2\"", StringComparison.Ordinal)));
        Assert.Throws<InvalidDataException>(() => ApplicationPreferencePreviewCodec.Import(
            json.Replace("{", "{/* malicious */", StringComparison.Ordinal)));
    }
}
