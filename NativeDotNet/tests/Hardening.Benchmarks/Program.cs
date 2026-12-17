using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;
using Hardening.Domain;

namespace Hardening.Benchmarks;

/// <summary>Starts the framework runner for read-only benchmark workloads.</summary>
internal static class Program
{
    private static void Main(string[] args)
    {
        BenchmarkSwitcher.FromAssembly(typeof(NativeBenchmarks).Assembly).Run(args);
    }
}

/// <summary>Measures catalog integrity verification and preset calculation without policy writes.</summary>
[MemoryDiagnoser]
public class NativeBenchmarks
{
    private readonly IReadOnlyList<CatalogEntry> records = Catalog.LoadEmbedded();
    private readonly Func<IReadOnlyList<CatalogEntry>> loadCatalog = Catalog.LoadEmbedded;

    /// <summary>Measures embedded catalog hash validation and parsing.</summary>
    [Benchmark]
    public IReadOnlyList<CatalogEntry> LoadCatalog() => this.loadCatalog();

    /// <summary>Measures maximal preset calculation over the admitted catalog.</summary>
    [Benchmark]
    public IReadOnlySet<string> SelectMaximal() => Selection.ForPreset(records, Preset.Maximal, 26300);
}
