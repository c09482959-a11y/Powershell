using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Exporters.Json;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Running;
using BenchmarkDotNet.Toolchains.InProcess.NoEmit;
using Hardening.Domain;

if (args.Length == 1 && args[0] == "--validate")
{
    var b = new DomainBenchmarks();
    b.Setup();
    if (b.LoadCatalog() != 342 || b.MinimumPreset() != 73 || b.MaximalPreset() != 337)
        return 1;
    Console.WriteLine("Catalog=342; Minimum=73; Maximal=337");
    return 0;
}
var job = Job.ShortRun.WithToolchain(InProcessNoEmitToolchain.Instance).WithLaunchCount(1).WithWarmupCount(3).WithIterationCount(5).DontEnforcePowerPlan().WithId("ControlledShortRun");
var config = ManualConfig.Create(DefaultConfig.Instance).AddJob(job).AddExporter(JsonExporter.Full);
var summary = BenchmarkRunner.Run<DomainBenchmarks>(config);
if (summary.Reports.Count() != 3 || summary.Reports.Any(r => !r.Success || r.ResultStatistics is null)) return 2;
return 0;

[MemoryDiagnoser]
public class DomainBenchmarks
{
    private IReadOnlyList<CatalogEntry> catalog = null!;
    [GlobalSetup]
    public void Setup() => catalog = Catalog.LoadEmbedded();
    [Benchmark]
    public int LoadCatalog() => Catalog.LoadEmbedded().Count;
    [Benchmark]
    public int MinimumPreset() => Selection.ForPreset(catalog, Preset.Minimum, 26100).Count;
    [Benchmark]
    public int MaximalPreset() => Selection.ForPreset(catalog, Preset.Maximal, 26100).Count;
}
