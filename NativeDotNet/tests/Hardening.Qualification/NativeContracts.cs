// <copyright file="NativeContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Qualification;

using ArchUnitNET.Loader;
using ArchUnitNET.xUnit;
using FsCheck.Xunit;
using Xunit;

/// <summary>Read-only contracts for the admitted native catalog and dependency boundaries.</summary>
public sealed class NativeContracts
{
    /// <summary>Verifies the complete embedded catalog and its unique identifiers.</summary>
    [Fact]
    public void CatalogPopulation()
    {
        var records = Catalog.LoadEmbedded();
        Assert.Equal(342, records.Count);
        Assert.Equal(342, records.Select(record => record.Id).Distinct(StringComparer.Ordinal).Count());
    }

    /// <summary>Verifies the catalog rejects invalid nested JSON.</summary>
    [Fact]
    public void RejectNestedJson() => Assert.Throws<InvalidDataException>(() => Catalog.Parse("[[]]"u8.ToArray()));

    /// <summary>For every build, automatic presets are nested and exclude custom-only controls.</summary>
    /// <param name="build">The arbitrary target Windows build number.</param>
    /// <returns>Whether the preset nesting contract holds for the generated build.</returns>
    [Property(MaxTest = 200, Replay = "12348,67897")]
    public bool PresetsAreNested(int build)
    {
        var records = Catalog.LoadEmbedded();
        var minimum = Selection.ForPreset(records, Preset.Minimum, build);
        var medium = Selection.ForPreset(records, Preset.Medium, build);
        var maximum = Selection.ForPreset(records, Preset.Maximal, build);
        return minimum.IsSubsetOf(medium) && medium.IsSubsetOf(maximum) &&
            !maximum.Overlaps(records.Where(record => record.CustomOnly).Select(record => record.Id));
    }

    /// <summary>Verifies the FIPS and BitLocker conflict is not silently accepted.</summary>
    [Fact]
    public void ConflictingControlsWarn() =>
        Assert.Contains(
            Selection.Warnings(Catalog.LoadEmbedded(), new HashSet<string>(StringComparer.Ordinal) { "R219", "R105" }),
            warning => warning.StartsWith("INVALID", StringComparison.Ordinal));

    /// <summary>Enforces the domain-to-Windows dependency boundary using ArchUnitNET.</summary>
    [Fact]
    public void ArchUnitDomainIsIndependent()
    {
        var architecture = new ArchLoader().LoadAssemblies(typeof(Catalog).Assembly, typeof(RegistryReader).Assembly).Build();
        ArchUnitNET.Fluent.ArchRuleDefinition.Types().That().ResideInNamespace("Hardening.Domain").Should()
            .NotDependOnAny(ArchUnitNET.Fluent.ArchRuleDefinition.Types().That().ResideInNamespace("Hardening.Windows")).Check(architecture);
    }

    /// <summary>Independently enforces the same boundary using NetArchTest.</summary>
    [Fact]
    public void NetArchDomainIsIndependent() =>
        Assert.True(NetArchTest.Rules.Types.InAssembly(typeof(Catalog).Assembly).ShouldNot()
            .HaveDependencyOn("Hardening.Windows").GetResult().IsSuccessful);
}
