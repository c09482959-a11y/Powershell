// <copyright file="Program.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

using Hardening.Windows.Checks;
using Microsoft.Win32;

if (args.Length > 0 && string.Equals(
    args[0], "--isolated-preference-crash", StringComparison.Ordinal))
{
    PreferenceCrashProcessChecks.RunChild(args);
    return;
}

if (args.Length == 3 && string.Equals(args[0], "--verify-ms-baseline-zip", StringComparison.Ordinal))
{
    byte[] archive = await File.ReadAllBytesAsync(args[1]).ConfigureAwait(false);
    MicrosoftBaselineZipPreview inventory =
        ReadOnlyMicrosoftBaselineZipPreview.Inspect(archive, args[2]);
    if (inventory.Sources.Count < 12 || inventory.MayApply ||
        inventory.SourceIndependentlyVerified || inventory.EffectiveHostComplianceMeasured ||
        inventory.Sources.Count(row => string.Equals(row.Format, "Registry.pol", StringComparison.Ordinal)) != 7 ||
        inventory.Sources.Count(row => string.Equals(row.Format, "SecurityInf", StringComparison.Ordinal)) != 4 ||
        inventory.Sources.Count(row => string.Equals(row.Format, "AuditCsv", StringComparison.Ordinal)) != 1)
    {
        throw new InvalidDataException("Official Microsoft baseline source population remains unqualified.");
    }

    Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(inventory));
    return;
}

if (args.Length == 5 && string.Equals(
    args[0], "--compare-ms-baseline-rules", StringComparison.Ordinal))
{
    MicrosoftBaselineRuleLedger prior = ReadOnlyMicrosoftBaselineRuleLedger.Inspect(
        await File.ReadAllBytesAsync(args[1]).ConfigureAwait(false), args[2]);
    MicrosoftBaselineRuleLedger current = ReadOnlyMicrosoftBaselineRuleLedger.Inspect(
        await File.ReadAllBytesAsync(args[3]).ConfigureAwait(false), args[4]);
    MicrosoftBaselineRuleDelta comparison = ReadOnlyMicrosoftBaselineRuleDelta.Compare(prior, current);
    if (prior.Rules.Count < 300 || current.Rules.Count < 300 ||
        prior.MayApply || current.MayApply || comparison.MayApply ||
        prior.SourceIndependentlyVerified || current.SourceIndependentlyVerified ||
        comparison.SourceIndependentlyVerified ||
        comparison.EffectiveHostComplianceMeasured)
    {
        throw new InvalidDataException("Official Microsoft rule census unqualified or unexpectedly authorized.");
    }

    Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(
        new { Previous = prior, Next = current, Delta = comparison }));
    return;
}

if (args.Length == 3 && string.Equals(
    args[0], "--observe-ms-baseline-registry", StringComparison.Ordinal))
{
    // Explicit Computer-only read-only evidence. Values are represented by hashes;
    // no source-to-catalog comparison is a policy application or compliance approval.
    MicrosoftBaselineRuleLedger source = ReadOnlyMicrosoftBaselineRuleLedger.Inspect(
        await File.ReadAllBytesAsync(args[1]).ConfigureAwait(false), args[2]);
    MicrosoftBaselineRegistryObservation result =
        ReadOnlyMicrosoftBaselineRegistryObserver.ObserveComputer(source);
    if (source.Rules.Count < 300 || result.Rows.Count != source.Rules.Count ||
        result.MayApply || result.EffectiveHostComplianceMeasured ||
        result.BaselinePublisherIndependentlyVerified ||
        !string.Equals(result.ObservationOrigin, "CurrentProcessRegistry64ReadOnly", StringComparison.Ordinal))
    {
        throw new InvalidDataException("Unqualified Microsoft registry source observation.");
    }

    Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(result));
    return;
}

if (args.SequenceEqual(new[] { "--compare-security" }))
{
    ReadComparison.RunSecurity();
    return;
}

if (args.SequenceEqual(new[] { "--compare-gpo" }))
{
    ReadComparison.Run();
    return;
}

static void Check(bool result, string name)
{
    Console.WriteLine((result ? "PASS " : "FAIL ") + name);
    if (!result)
    {
        throw new InvalidOperationException(name);
    }
}

Check(string.Equals(RegistryReader.Format(RegistryValueKind.DWord, -1), "DWORD:4294967295", StringComparison.Ordinal), "unsigned DWORD");
Check(string.Equals(RegistryReader.Format(RegistryValueKind.QWord, -1L), "QWORD:18446744073709551615", StringComparison.Ordinal), "unsigned QWORD");
Check(string.Equals(RegistryReader.Format(RegistryValueKind.String, "test"), "SZ:test", StringComparison.Ordinal), "SZ");
Check(string.Equals(RegistryReader.Format(RegistryValueKind.ExpandString, "%SystemRoot%"), "EXSZ:%SystemRoot%", StringComparison.Ordinal), "unexpanded string");
Check(!RegistryReader.Observe(Catalog.LoadEmbedded().First(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal))).Known, "nonregistry unknown");
try
{
    RegistryReader.Format(RegistryValueKind.DWord, "1");
    throw new InvalidOperationException("Incorrect type accepted");
}
catch (InvalidDataException)
{
    Console.WriteLine(new System.Resources.ResourceManager("Hardening.Windows.Checks.Messages", typeof(Program).Assembly).GetString("IncorrectType", System.Globalization.CultureInfo.InvariantCulture));
}

Console.WriteLine(new System.Resources.ResourceManager("Hardening.Windows.Checks.Messages", typeof(Program).Assembly).GetString("Summary", System.Globalization.CultureInfo.InvariantCulture));
Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {PolicyChecks.Run()} additional policy/INF fixture checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {AuditHostsChecks.Run()} audit/hosts checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {SecurityChecks.Run()} security fixture checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {LocalFeatureChecks.Run()} local feature checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {AuditReportChecks.Run()} audit report checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {GuestAccountChecks.Run()} guest account checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {SecurityExportChecks.Run()} security export checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {AclInspectionChecks.Run()} ACL readiness checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {JournalKeyChecks.Run()} journal key checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {HandleFileChecks.Run()} handle inspection checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {DirectoryPinChecks.Run()} directory pin checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {ReadinessProbeChecks.Run()} readiness probe checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {ApplicationControlInventoryChecks.Run()} application-control candidate boundary checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {PreferenceCrashProcessChecks.Run()} isolated DPAPI cross-process crash/recovery checks."));
