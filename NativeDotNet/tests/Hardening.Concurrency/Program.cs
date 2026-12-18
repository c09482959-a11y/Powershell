// <copyright file="Program.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

using Hardening.Domain;
using Microsoft.Coyote;
using Microsoft.Coyote.Specifications;
using Microsoft.Coyote.SystematicTesting;

var configuration = Configuration.Create().WithTestingIterations(100);
using var engine = TestingEngine.Create(configuration, ConcurrentReads);
engine.Run();
Console.WriteLine($"Coyote found {engine.TestReport.NumOfFoundBugs} concurrency bug(s).");
return engine.TestReport.NumOfFoundBugs == 0 ? 0 : 1;

static async Task ConcurrentReads()
{
    var first = Task.Run(() => Selection.ForPreset(Catalog.LoadEmbedded(), Preset.Minimum, 26300));
    var second = Task.Run(() => Selection.ForPreset(Catalog.LoadEmbedded(), Preset.Maximal, 26300));
    await Task.WhenAll(first, second).ConfigureAwait(false);
    var minimum = await first.ConfigureAwait(false);
    var maximum = await second.ConfigureAwait(false);
    Specification.Assert(
        minimum.Count == 73 && maximum.Count == 337 && minimum.IsSubsetOf(maximum),
        "Concurrent read-only preset calculations must remain deterministic.");
}
