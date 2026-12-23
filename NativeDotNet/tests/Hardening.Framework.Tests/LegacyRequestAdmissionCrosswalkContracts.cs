// <copyright file="LegacyRequestAdmissionCrosswalkContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Globalization;
using System.Text;
using System.Text.Json;
using Xunit;

/// <summary>Source-derived historical operation-request safety properties compared with the non-authorizing native envelope.</summary>
public sealed class LegacyRequestAdmissionCrosswalkContracts
{
    private const string RequestId = "0dc04b2c-f43b-4411-b808-0a3d053b1806";
    private static readonly DateTimeOffset At = new(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);
    private static readonly string[] AdmittedIds = Catalog.LoadEmbedded().Take(2).Select(x => x.Id).ToArray();

    /// <summary>A known Apply control is structurally valid but execution still fails closed.</summary>
    [Fact]
    public void ApplyAdmitsOnlyNonAuthorizingStructuralIntent()
    {
        Assert.True(LegacyAdmits(Legacy(), At));
        var modern = MutationEnvelopeWireParser.Parse(Modern());
        Assert.True(MutationEnvelopeInspector.Inspect(modern).StructurallyValid);
        Assert.False(BrokerAdmissionGate.Assess(modern).Permitted);
    }

    /// <summary>Older ResetToWindowsDefaults is renamed Reset, and neither can currently execute.</summary>
    [Fact]
    public void ExplicitResetNameChangeIsSafe()
    {
        Assert.True(LegacyAdmits(Legacy(action: "ResetToWindowsDefaults"), At));
        Assert.False(ModernAdmits(Modern(action: "ResetToWindowsDefaults")));
        var intent = MutationEnvelopeWireParser.Parse(Modern(action: "Reset"));
        Assert.False(BrokerAdmissionGate.Assess(intent).Permitted);
    }

    /// <summary>The six-field legacy wire cannot be passed to the new four-field parser.</summary>
    [Fact]
    public void LegacyFormatCannotBeSilentlyReinterpreted()
    {
        Assert.False(ModernAdmits(Legacy()));
        Assert.False(LegacyAdmits(Modern(), At));
    }

    /// <summary>Unsupported actions remain rejected by both structural boundaries.</summary>
    /// <param name="action">Test input for the documented contract.</param>
    [Theory]
    [InlineData("Restore")]
    [InlineData("ExecuteCommand")]
    [InlineData("apply")]
    [InlineData("")]
    public void UnsupportedActionIsDenied(string action)
    {
        Assert.False(LegacyAdmits(Legacy(action: action), At));
        Assert.False(ModernAdmits(Modern(action: action)));
    }

    /// <summary>Duplicate and unknown canonical IDs must never become privileged scope.</summary>
    [Fact]
    public void DuplicateAndUnknownIdsFailClosed()
    {
        string[] duplicates = [AdmittedIds[0], AdmittedIds[0]];
        string[] unknown = ["ZZZZ"];
        Assert.False(LegacyAdmits(Legacy(ids: duplicates), At));
        Assert.False(ModernAdmits(Modern(ids: duplicates)));
        Assert.False(LegacyAdmits(Legacy(ids: unknown), At));
        Assert.False(ModernAdmits(Modern(ids: unknown)));
    }

    /// <summary>Both formats fail closed for a zero-length scope.</summary>
    [Fact]
    public void EmptySelectionRejected()
    {
        Assert.False(LegacyAdmits(Legacy(ids: []), At));
        Assert.False(ModernAdmits(Modern(ids: [])));
    }

    /// <summary>Extra arbitrary paths or commands are not admissible fields.</summary>
    [Fact]
    public void ExtraFieldsRejected()
    {
        Assert.False(LegacyAdmits(
            Replace(Legacy(), "\"schemaVersion\":1", "\"schemaVersion\":1,\"path\":\"C:\\\\Windows\""), At));
        Assert.False(ModernAdmits(
            Replace(Modern(), "\"Action\":\"Apply\"", "\"Action\":\"Apply\",\"path\":\"C:\\\\Windows\"")));
    }

    /// <summary>Duplicate JSON members are not last-wins ambiguous policy instructions.</summary>
    [Fact]
    public void DuplicateFieldsRejected()
    {
        Assert.False(LegacyAdmits(
            Replace(Legacy(), "\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1"), At));
        Assert.False(ModernAdmits(
            Replace(Modern(), "\"Action\":\"Apply\"", "\"Action\":\"Apply\",\"Action\":\"Reset\"")));
    }

    /// <summary>Wrong catalog identity must not be admitted as policy intent.</summary>
    [Fact]
    public void ForeignCatalogRejected()
    {
        string digest = new('0', 64);
        Assert.False(LegacyAdmits(Legacy(hash: digest), At));
        Assert.False(ModernAdmits(Modern(hash: digest)));
    }

    /// <summary>Legacy five-minute freshness and 30-second future tolerance are preserved as migration obligations.</summary>
    /// <param name="seconds">The seconds input provided to OriginalTimestampBoundariesAreDocumented for isolated contract validation.</param>
    /// <param name="admitted">The admitted input provided to OriginalTimestampBoundariesAreDocumented for isolated contract validation.</param>
    [Theory]
    [InlineData(-360, false)]
    [InlineData(-300, true)]
    [InlineData(30, true)]
    [InlineData(31, false)]
    public void OriginalTimestampBoundariesAreDocumented(int seconds, bool admitted)
    {
        Assert.Equal(admitted, LegacyAdmits(Legacy(created: At.AddSeconds(seconds)), At));
        Assert.False(BrokerAdmissionGate.Assess(MutationEnvelopeWireParser.Parse(Modern())).Permitted);
    }

    /// <summary>Canonical order is a stricter modern contract, not a proved identical wire representation.</summary>
    [Fact]
    public void NewCanonicalOrderRequirementIsExplicitlyDifferent()
    {
        string[] reverse = [AdmittedIds[1], AdmittedIds[0]];
        Assert.True(LegacyAdmits(Legacy(ids: reverse), At));
        Assert.False(ModernAdmits(Modern(ids: reverse)));
        Assert.True(ModernAdmits(Modern(ids: AdmittedIds)));
    }

    /// <summary>Both parsers reject excessive input using their separately documented bounds.</summary>
    [Fact]
    public void ResourceLimitsRemainBounded()
    {
        Assert.False(LegacyAdmits(new byte[(16 * 1024) + 1], At));
        Assert.False(ModernAdmits(new byte[8193]));
    }

    private static byte[] Legacy(
        string action = "Apply", string[]? ids = null, DateTimeOffset? created = null, string? hash = null) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            operation = action,
            operationId = RequestId,
            catalogSha256 = hash ?? Catalog.ExpectedHash,
            createdUtc = (created ?? At).ToString("O", CultureInfo.InvariantCulture),
            policyIds = ids ?? [AdmittedIds[0]],
        });

    private static byte[] Modern(string action = "Apply", string[]? ids = null, string? hash = null) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId = RequestId,
            Action = action,
            CatalogHash = hash ?? Catalog.ExpectedHash,
            ControlIds = ids ?? [AdmittedIds[0]],
        });

    private static byte[] Replace(byte[] data, string old, string replacement) =>
        Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(data).Replace(old, replacement, StringComparison.Ordinal));

    // Independent source-derived reference, from the legacy OperationRequestValidator:
    // original source SHA-256 7a48c47ba43a3b8de67ce0c1e6ed43f9930dea8f3649148f0c9f09f6581f42a6.
    private static bool LegacyAdmits(ReadOnlyMemory<byte> encoded, DateTimeOffset now)
    {
        if (encoded.IsEmpty || encoded.Length > 16 * 1024)
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(encoded, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4,
            });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            if (!HasValidLegacyObjectShape(root))
            {
                return false;
            }

            static string? Field(JsonElement value, string name)
            {
                var field = value.GetProperty(name);
                return field.ValueKind == JsonValueKind.String ? field.GetString() : null;
            }

            if (Field(root, "operation") is not ("Apply" or "ResetToWindowsDefaults") ||
                !Guid.TryParseExact(Field(root, "operationId"), "D", out Guid id) ||
                id == Guid.Empty ||
                !string.Equals(Field(root, "catalogSha256"), Catalog.ExpectedHash, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!DateTimeOffset.TryParseExact(
                Field(root, "createdUtc"), "O", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTimeOffset created) ||
                created.Offset != TimeSpan.Zero || created > now.AddSeconds(30) ||
                now - created > TimeSpan.FromMinutes(5))
            {
                return false;
            }

            return HasCanonicalPolicyIds(root);
        }
        catch (JsonException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static bool ModernAdmits(byte[] bytes)
    {
        try
        {
            return MutationEnvelopeInspector.Inspect(MutationEnvelopeWireParser.Parse(bytes)).StructurallyValid;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    private static bool HasValidLegacyObjectShape(JsonElement root)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in root.EnumerateObject())
        {
            if (!seen.Add(property.Name) || property.Name is not (
                "schemaVersion" or "operation" or "operationId" or
                "catalogSha256" or "createdUtc" or "policyIds"))
            {
                return false;
            }
        }

        if (seen.Count != 6 ||
            root.GetProperty("schemaVersion").ValueKind != JsonValueKind.Number ||
            !root.GetProperty("schemaVersion").TryGetInt32(out int schema) || schema != 1)
        {
            return false;
        }

        return true;
    }

    private static bool HasCanonicalPolicyIds(JsonElement root)
    {
        var entries = root.GetProperty("policyIds");
        if (entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() is < 1 or > 342)
        {
            return false;
        }

        var canonical = Catalog.LoadEmbedded().Select(x => x.Id).ToHashSet(StringComparer.Ordinal);
        var selected = new HashSet<string>(StringComparer.Ordinal);
        foreach (var element in entries.EnumerateArray())
        {
            if (element.ValueKind != JsonValueKind.String ||
                !canonical.Contains(element.GetString() ?? string.Empty) ||
                !selected.Add(element.GetString() ?? string.Empty))
            {
                return false;
            }
        }

        return true;
    }
}
