// <copyright file="Program.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

using Hardening.Concurrency;
using Microsoft.Coyote;
using Microsoft.Coyote.SystematicTesting;

bool detectorControl = args is ["--negative-control"];
bool seededJournalCase = args is [var candidate] &&
    candidate.StartsWith("--journal-admission-seed=", StringComparison.Ordinal);
bool journalCase = args is ["--journal-admission"] or ["--journal-negative-control"] || seededJournalCase;
bool journalDetector = args is ["--journal-negative-control"];
int randomSeed = 20261219;
bool validJournalSeed = !seededJournalCase ||
    (int.TryParse(
        args[0].AsSpan("--journal-admission-seed=".Length),
        System.Globalization.NumberStyles.None,
        System.Globalization.CultureInfo.InvariantCulture,
        out randomSeed) && randomSeed > 0);
if (args.Length > 1 || (args.Length == 1 && !detectorControl && !journalCase) || !validJournalSeed)
{
    await Console.Error.WriteLineAsync("Unknown Coyote qualification argument.").ConfigureAwait(false);
    return 4;
}

var configuration = Configuration.Create()
    .WithTestingIterations(100)
    .WithRandomGeneratorSeed((uint)randomSeed)
    .WithRandomStrategy()
    .WithTelemetryEnabled(false);
using var engine = TestingEngine.Create(
    configuration,
    runtime =>
    {
        if (journalCase)
        {
            runtime.CreateActor(new JournalCoordinator().GetType(), new JournalStartCase(journalDetector));
        }
        else
        {
            runtime.CreateActor(new PresetCoordinator().GetType(), new StartCase(detectorControl));
        }
    });
engine.Run();
var report = engine.TestReport;
string scenarioIdentity = journalCase ? "journal-generation" : "preset-selection";
string detectorIdentity = detectorControl || journalDetector ? "negative" : "normal";
await Console.Out.WriteLineAsync(System.Text.Json.JsonSerializer.Serialize(new
{
    scenario = scenarioIdentity,
    detector = detectorIdentity,
})).ConfigureAwait(false);
await Console.Out.WriteLineAsync($"COYOTE_CONTROLLED_OPERATIONS={report.TotalControlledOperations}").ConfigureAwait(false);
await Console.Out.WriteLineAsync($"COYOTE_EXPLORED_FAIR_PATHS={report.NumOfExploredFairPaths}").ConfigureAwait(false);
await Console.Out.WriteLineAsync($"COYOTE_FOUND_BUGS={report.NumOfFoundBugs}").ConfigureAwait(false);
await Console.Out.WriteLineAsync($"COYOTE_RANDOM_SEED={randomSeed}").ConfigureAwait(false);
await Console.Out.WriteLineAsync(report.ToString()).ConfigureAwait(false);
if (report.InternalErrors.Count != 0)
{
    return 3;
}

if (detectorControl || journalDetector)
{
    return report.NumOfFoundBugs > 0 ? 0 : 5;
}

bool admitted = report is { NumOfFoundBugs: 0, TotalControlledOperations: >= 300, NumOfExploredFairPaths: 100 };
if (!admitted)
{
    await Console.Error.WriteLineAsync(
        $"COYOTE_ADMISSION_FAILURE_METRICS=BUGS:{report.NumOfFoundBugs};OPS:{report.TotalControlledOperations};FAIR_PATHS:{report.NumOfExploredFairPaths}")
        .ConfigureAwait(false);
}

return admitted ? 0 : 1;
