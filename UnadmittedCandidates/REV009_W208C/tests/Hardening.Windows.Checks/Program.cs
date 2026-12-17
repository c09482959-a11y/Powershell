// <copyright file="Program.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

using Hardening.Domain;
using Hardening.Windows;
using Hardening.Windows.Checks;
using Microsoft.Win32;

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

void Check(bool result, string name)
{
    if (!result)
    {
        throw new InvalidOperationException(name);
    }

    Console.WriteLine("PASS " + name);
}

Check(string.Equals(RegistryReader.Format(RegistryValueKind.DWord, -1), "DWORD:4294967295", StringComparison.Ordinal), "unsigned DWORD");
Check(string.Equals(RegistryReader.Format(RegistryValueKind.QWord, -1L), "QWORD:18446744073709551615", StringComparison.Ordinal), "unsigned QWORD");
Check(string.Equals(RegistryReader.Format(RegistryValueKind.String, "test"), "SZ:test", StringComparison.Ordinal), "SZ");
Check(string.Equals(RegistryReader.Format(RegistryValueKind.ExpandString, "%TEMP%"), "EXSZ:%TEMP%", StringComparison.Ordinal), "unexpanded string");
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
