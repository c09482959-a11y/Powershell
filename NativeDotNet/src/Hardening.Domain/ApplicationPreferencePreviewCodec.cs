// <copyright file="ApplicationPreferencePreviewCodec.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>Strict, bounded JSON interchange for nonprivileged, uncommitted settings drafts.</summary>
public static class ApplicationPreferencePreviewCodec
{
    private const int MaxTextLength = 4096;
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = true,
    };

    private static readonly HashSet<string> RequiredNames = new(StringComparer.Ordinal)
    {
        "schemaVersion",
        "theme",
        "density",
        "reducedMotion",
        "showTooltips",
        "startMaximized",
        "rememberLastPage",
        "maxParallelAssessments",
        "assessmentTimeoutSeconds",
        "notificationsEnabled",
        "reportFormat",
    };

    /// <summary>Creates safe in-memory defaults with no Windows-policy authority.</summary>
    /// <returns>An immutable non-committed preference draft.</returns>
    public static ApplicationPreferencePreview Defaults() => new(
        SchemaVersion: 1,
        Theme: "Refined Indigo",
        Density: "Comfortable",
        ReducedMotion: false,
        ShowTooltips: true,
        StartMaximized: true,
        RememberLastPage: false,
        MaxParallelAssessments: 2,
        AssessmentTimeoutSeconds: 30,
        NotificationsEnabled: false,
        ReportFormat: "HTML");

    /// <summary>Parses only the exact known JSON schema; never writes or activates preferences.</summary>
    /// <param name="json">Untrusted application-preferences draft.</param>
    /// <returns>An independently validated inert draft.</returns>
    public static ApplicationPreferencePreview Import(string? json)
    {
        if (string.IsNullOrWhiteSpace(json) || json.Length > MaxTextLength)
        {
            throw new InvalidDataException("Missing or excessive application preference draft.");
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(
                json,
                new JsonDocumentOptions
                {
                    MaxDepth = 8,
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                });
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException("Application preferences require one JSON object.");
            }

            var found = new HashSet<string>(StringComparer.Ordinal);
            foreach (string propertyName in doc.RootElement.EnumerateObject().Select(property => property.Name))
            {
                bool uniqueSupportedName = found.Add(propertyName) && RequiredNames.Contains(propertyName);
                if (!uniqueSupportedName)
                {
                    throw new InvalidDataException("Unknown or duplicated application preference property.");
                }
            }

            if (!found.SetEquals(RequiredNames))
            {
                throw new InvalidDataException("Application preference draft is incomplete.");
            }

            ApplicationPreferencePreview decoded =
                JsonSerializer.Deserialize<ApplicationPreferencePreview>(json, Options) ??
                throw new InvalidDataException("Application preference draft decoded to null.");
            RequireValid(decoded);
            return decoded;
        }
        catch (JsonException error)
        {
            throw new InvalidDataException("Malformed application preference JSON.", error);
        }
    }

    /// <summary>Serializes only a validated, nonprivileged in-memory draft; writes no files.</summary>
    /// <param name="value">A strictly typed candidate.</param>
    /// <returns>Bounded canonical JSON for preview, not persistence or authorization.</returns>
    public static string Export(ApplicationPreferencePreview value)
    {
        RequireValid(value);
        string json = JsonSerializer.Serialize(value, Options);
        if (json.Length > MaxTextLength)
        {
            throw new InvalidDataException("Serialized application preferences are excessive.");
        }

        return json;
    }

    /// <summary>Validates only safe preferences; no absent backend is implicitly enabled.</summary>
    /// <param name="value">In-memory preference draft.</param>
    public static void RequireValid(ApplicationPreferencePreview? value)
    {
        if (value is null || value.SchemaVersion != 1 ||
            value.Theme is not ("Refined Indigo" or "Enterprise Light") ||
            value.Density is not ("Comfortable" or "Compact") ||
            value.MaxParallelAssessments is < 1 or > 4 ||
            value.AssessmentTimeoutSeconds is < 5 or > 300 ||
            value.ReportFormat is not ("HTML" or "CSV") ||
            value.NotificationsEnabled)
        {
            throw new InvalidDataException("Unsupported or unsafe nonprivileged preference draft.");
        }
    }
}
