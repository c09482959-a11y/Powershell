// <copyright file="NativeBenchmarks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.BenchmarkWorkloads;

using BenchmarkDotNet.Attributes;
using Hardening.Domain;

/// <summary>Measures catalog integrity verification and preset calculation without policy writes.</summary>
[MemoryDiagnoser]
public class NativeBenchmarks
{
    private readonly IReadOnlyList<CatalogEntry> records = Catalog.LoadEmbedded();
    private readonly Func<IReadOnlyList<CatalogEntry>> loadCatalog = Catalog.LoadEmbedded;

    /// <summary>Measures embedded catalog hash validation and parsing.</summary>
    /// <returns>The independently loaded catalog.</returns>
    [Benchmark]
    public IReadOnlyList<CatalogEntry> LoadCatalog() => this.loadCatalog();

    /// <summary>Measures maximal preset calculation over the admitted catalog.</summary>
    /// <returns>Selected maximal policy identities for the benchmark.</returns>
    [Benchmark]
    public IReadOnlySet<string> SelectMaximal() => Selection.ForPreset(this.records, Preset.Maximal, 26300);
}
