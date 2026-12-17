// <copyright file="CatalogEntry.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;
using System.Text.Json.Serialization;

/// <summary>Represents one immutable, typed entry from the admitted security catalog.</summary>
public sealed record CatalogEntry
{
    /// <summary>Gets the stable catalog control identifier.</summary>
    public required string Id { get; init; }

    /// <summary>Gets the adapter category used to interpret the control value.</summary>
    public required string Kind { get; init; }

    /// <summary>Gets the display category for navigation and grouping.</summary>
    public required string Category { get; init; }

    /// <summary>Gets the topic used for display and selection warnings.</summary>
    public required string Topic { get; init; }

    /// <summary>Gets the human-readable control name.</summary>
    public required string Label { get; init; }

    /// <summary>Gets the computer or user policy scope.</summary>
    public required string Scope { get; init; }

    /// <summary>Gets the adapter-specific policy key or identity.</summary>
    public required string Key { get; init; }

    /// <summary>Gets the named setting within the policy key.</summary>
    public required string Name { get; init; }

    /// <summary>Gets the original catalog value without runtime reinterpretation.</summary>
    public required string Value { get; init; }

    /// <summary>Gets the earliest preset tier containing the control.</summary>
    public required string Tier { get; init; }

    /// <summary>Gets the baseline source page reference.</summary>
    public required string Page { get; init; }

    /// <summary>Gets the optional source reference.</summary>
    public string? Reference { get; init; }

    /// <summary>Gets the optional documented benefit.</summary>
    public string? Pros { get; init; }

    /// <summary>Gets the optional documented compatibility or operational concern.</summary>
    public string? Cons { get; init; }

    /// <summary>Gets the optional supporting evidence reference.</summary>
    public string? Evidence { get; init; }

    /// <summary>Gets the minimum supported Windows build when a threshold is recorded.</summary>
    public int? MinBuild { get; init; }

    /// <summary>Gets a value indicating whether automatic preset selection excludes this control.</summary>
    public bool CustomOnly { get; init; }

    /// <summary>Gets the comparison target, translating the three local controls into their observation labels.</summary>
    [JsonIgnore]
    public string EffectiveDesired => this.Id switch
    {
        "L001" => "Disabled",
        "L002" => "Disabled on adapters",
        "L003" => "WPAD entry present",
        _ => this.Value,
    };

    /// <summary>Gets the unsigned 32-bit value of a registry DWORD catalog entry.</summary>
    /// <exception cref="InvalidOperationException">The control is not a registry DWORD.</exception>
    [JsonIgnore]
    public uint RegistryDword => string.Equals(this.Kind, "Registry", StringComparison.Ordinal) && this.Value.StartsWith("DWORD:", StringComparison.Ordinal)
        ? uint.Parse(this.Value.AsSpan(6), NumberStyles.None, CultureInfo.InvariantCulture)
        : throw new InvalidOperationException("Not a registry DWORD.");

    /// <summary>Checks the recorded minimum build threshold only.</summary>
    /// <param name="build">The Windows build under consideration.</param>
    /// <returns>Whether the recorded threshold is satisfied.</returns>
    public bool Applicable(int build) => build > 0 && (this.MinBuild is null || build >= this.MinBuild);
}
