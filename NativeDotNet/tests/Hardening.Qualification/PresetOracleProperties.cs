// <copyright file="PresetOracleProperties.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Qualification;

using FsCheck.Xunit;
using Xunit;

/// <summary>Independent generated invariants for native preset eligibility and catalog composition.</summary>
public sealed class PresetOracleProperties
{
    /// <summary>Compares every catalog control against a separately expressed tier-and-build membership rule.</summary>
    /// <param name="rawBuild">Generated build seed, reduced to a bounded test build number.</param>
    /// <returns>Whether all three selections exactly match the reference membership calculation.</returns>
    [Property(MaxTest = 450, Replay = "12345,67891")]
    public bool PresetsMatchIndependentMembershipOracle(int rawBuild)
    {
        int build = (int)((uint)rawBuild % 40000U);
        var catalog = Catalog.LoadEmbedded();
        foreach (var preset in new[] { Preset.Minimum, Preset.Medium, Preset.Maximal })
        {
            var selection = Selection.ForPreset(catalog, preset, build);
            var expected = catalog.Where(row =>
                build >= 1 &&
                (row.MinBuild is null || build >= row.MinBuild) &&
                !row.CustomOnly &&
                (string.Equals(row.Tier, "Minimum", StringComparison.Ordinal) ||
                 (string.Equals(row.Tier, "Medium", StringComparison.Ordinal) && preset is not Preset.Minimum) ||
                 (string.Equals(row.Tier, "Maximal", StringComparison.Ordinal) && preset is Preset.Maximal)))
                 .Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
            if (selection.Count != expected.Count || !selection.SetEquals(expected))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Reordering admissible source identities must not change automatically selected controls.</summary>
    /// <param name="rawBuild">Generated build seed.</param>
    /// <param name="rawRotation">Generated catalog rotation seed.</param>
    /// <returns>Whether selection is invariant under a deterministic reordering.</returns>
    [Property(MaxTest = 300, Replay = "12346,67893")]
    public bool ReorderedCatalogSelectionIsInvariant(int rawBuild, int rawRotation)
    {
        int build = (int)((uint)rawBuild % 40000U);
        var original = Catalog.LoadEmbedded();
        int offset = (int)((uint)rawRotation % (uint)original.Count);
        var rotated = original.Skip(offset).Concat(original.Take(offset)).ToArray();
        foreach (var preset in new[] { Preset.Minimum, Preset.Medium, Preset.Maximal })
        {
            if (!Selection.ForPreset(original, preset, build)
                .SetEquals(Selection.ForPreset(rotated, preset, build)))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Any generated invalid enum value must fail explicitly, rather than selecting an unintended tier.</summary>
    /// <param name="seed">Generated invalid-preset seed.</param>
    /// <returns>Whether unsupported presets are always rejected with the correct parameter name.</returns>
    [Property(MaxTest = 250, Replay = "12347,67895")]
    public bool UnknownPresetNeverSelectsAnything(int seed)
    {
        int invalidValue = 10 + (int)((uint)seed % 500U);
        var error = Record.Exception(() => Selection.ForPreset(
            Catalog.LoadEmbedded(), (Preset)invalidValue, 22621));
        return error is ArgumentOutOfRangeException { ParamName: "preset" };
    }

    /// <summary>Cover the exact edges of all observed minimum Windows build thresholds.</summary>
    [Fact]
    public void CatalogMinimumBuildEdgesMatchIndependentOracle()
    {
        var records = Catalog.LoadEmbedded();
        foreach (var boundary in records.Where(row => row.MinBuild.HasValue).Select(row => row.MinBuild!.Value).Distinct())
        {
            foreach (int build in new[] { boundary - 1, boundary, boundary + 1 })
            {
                foreach (var preset in new[] { Preset.Minimum, Preset.Medium, Preset.Maximal })
                {
                    var selected = Selection.ForPreset(records, preset, build);
                    foreach (var row in records)
                    {
                        int level = preset switch
                        {
                            Preset.Minimum => 1,
                            Preset.Medium => 2,
                            Preset.Maximal => 3,
                            _ => throw new InvalidOperationException("Unknown preset in independent oracle."),
                        };
                        int tier = row.Tier switch
                        {
                            "Minimum" => 1,
                            "Medium" => 2,
                            "Maximal" => 3,
                            _ => throw new InvalidOperationException("Unknown tier in independent oracle."),
                        };
                        bool expected = build > 0 && (!row.MinBuild.HasValue || build >= row.MinBuild.Value)
                            && !row.CustomOnly && tier <= level;
                        Assert.Equal(expected, selected.Contains(row.Id));
                    }
                }
            }
        }
    }
}
