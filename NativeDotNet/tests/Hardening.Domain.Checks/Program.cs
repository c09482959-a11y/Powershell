// <copyright file="Program.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

using System.Text;
using System.Text.Json;
using Hardening.Domain;
using Hardening.Domain.Checks;

var messages = new System.Resources.ResourceManager("Hardening.Domain.Checks.Messages", typeof(Program).Assembly);
var records = Catalog.LoadEmbedded();
int passed = 0;
void Check(bool condition, string label)
{
    if (!condition)
    {
        throw new InvalidOperationException(label);
    }

    passed++;
    Console.WriteLine("PASS " + label);
}

void Reject(byte[] bytes, string label)
{
    try
    {
        Catalog.Parse(bytes);
    }
    catch (Exception ex) when (ex is InvalidDataException or JsonException or FormatException or OverflowException)
    {
        Check(condition: true, label);
        return;
    }

    throw new InvalidOperationException("Accepted " + label);
}

Check(records.Count == 342, "catalog records");
Check(records.Select(r => r.Id).Distinct(StringComparer.Ordinal).Take(343).Count() == 342, "unique IDs");
Check(Selection.ForPreset(records, Preset.Minimum, 26300).Count == 73, "Minimum 73");
Check(Selection.ForPreset(records, Preset.Medium, 26300).Count == 193, "Medium 193");
Check(Selection.ForPreset(records, Preset.Maximal, 26300).Count == 337, "Maximal 337");
Check(!Selection.ForPreset(records, Preset.Maximal, 26300).Overlaps(records.Where(r => r.CustomOnly).Select(r => r.Id)), "custom exclusions");
Check(records.Where(r => !r.Applicable(22620)).Take(12).Count() == 11 && records.All(r => r.Applicable(22621)), "build boundaries");
Check(string.Equals(records.Single(r => string.Equals(r.Id, "L001", StringComparison.Ordinal)).EffectiveDesired, "Disabled", StringComparison.Ordinal), "SMB effective target");
Check(string.Equals(records.Single(r => string.Equals(r.Id, "L002", StringComparison.Ordinal)).EffectiveDesired, "Disabled on adapters", StringComparison.Ordinal), "NetBIOS effective target");
Check(string.Equals(records.Single(r => string.Equals(r.Id, "L003", StringComparison.Ordinal)).EffectiveDesired, "WPAD entry present", StringComparison.Ordinal), "WPAD effective target");
Check(Selection.Warnings(records, new HashSet<string>(StringComparer.Ordinal) { "R219", "R105" }).Any(w => w.StartsWith("INVALID", StringComparison.Ordinal)), "conflict warning");
Reject(Encoding.UTF8.GetBytes("[[]]"), "nested array");
var json = JsonSerializer.Serialize(records);
Reject(Encoding.UTF8.GetBytes(json.Replace("\"MinBuild\":22621", "\"MinBuild\":[22621]", StringComparison.Ordinal)), "array MinBuild");
Reject(Encoding.UTF8.GetBytes(json.Replace("\"MinBuild\":22621", "\"MinBuild\":2147483648", StringComparison.Ordinal)), "integer overflow");
Reject(Encoding.UTF8.GetBytes(json.Replace("\"Id\":\"R001\"", "\"Id\":\"R001\",\"Id\":\"R001\"", StringComparison.Ordinal)), "duplicate property");
Reject(Encoding.UTF8.GetBytes(json.Replace("\"Id\":\"R002\"", "\"Id\":\"R001\"", StringComparison.Ordinal)), "duplicate ID");
Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {passed} checks. No Windows policy changes."));
var right = records.Single(r => string.Equals(r.Id, "S011", StringComparison.Ordinal));
Check(PolicyComparison.Equal(right, "*S-1-5-19,*S-1-5-32-544", right.Value), "unordered rights equivalent");
Check(!PolicyComparison.Equal(right, string.Empty, right.Value), "empty right not matching assigned right");
var registry = records.Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal));
Check(string.Equals(PolicyComparison.Status(registry, applicable: true, selected: true, policyKnown: true, registry.Value, liveKnown: true, "DWORD:0"), "Policy matches; live differs", StringComparison.Ordinal), "live divergence");
Check(string.Equals(PolicyComparison.Status(registry, applicable: true, selected: true, policyKnown: true, registry.Value, liveKnown: false, "Unknown"), "Policy matches; live unknown", StringComparison.Ordinal), "live unknown");
Check(string.Equals(PolicyComparison.Status(registry, applicable: true, selected: true, policyKnown: false, "Unknown", liveKnown: true, registry.Value), "Unknown / unreadable", StringComparison.Ordinal), "live match cannot substitute policy");
Console.WriteLine(messages.GetString("PolicySummary", System.Globalization.CultureInfo.CurrentUICulture));

var smb = records.Single(r => string.Equals(r.Id, "L001", StringComparison.Ordinal));
Check(PolicyComparison.Equal(smb, "DisabledWithPayloadRemoved", "Disabled"), "SMB removed counts as disabled");
Check(PolicyComparison.Equal(smb, "Absent", "Disabled"), "SMB absent counts as disabled");
Check(!PolicyComparison.Equal(smb, "Enable pending", "Disabled"), "SMB pending not a match");
var netbios = records.Single(r => string.Equals(r.Id, "L002", StringComparison.Ordinal));
Check(PolicyComparison.Equal(netbios, "Disabled (3 adapters)", "Disabled on adapters"), "NetBIOS disabled adapter population");
Check(!PolicyComparison.Equal(netbios, "Disabled (0 adapters)", "Disabled on adapters"), "NetBIOS empty population not a match");
Check(!PolicyComparison.Equal(netbios, "Not disabled (1/3)", "Disabled on adapters"), "NetBIOS mixed population not a match");
Console.WriteLine(messages.GetString("LocalSummary", System.Globalization.CultureInfo.CurrentUICulture));

var preview = SelectionPreview.Build(records, new HashSet<string>(StringComparer.Ordinal) { "R001", "L001" }, 26300, new Dictionary<string, (string, bool, string, bool)>(StringComparer.Ordinal) { { "R001", (registry.Value, true, registry.Value, true) } });
Check(preview.Items.Count == 2, "preview selected population");
Check(preview.Blockers.Any(s => s.StartsWith("Managed policy IDs unavailable", StringComparison.Ordinal)), "preview blocks missing managed baseline");
Check(preview.Blockers.Any(s => s.Contains("No mutation authorized", StringComparison.Ordinal)), "preview never authorizes writes");
var conflicted = SelectionPreview.Build(records, new HashSet<string>(StringComparer.Ordinal) { "R219", "R105" }, 26300, new Dictionary<string, (string, bool, string, bool)>(StringComparer.Ordinal));
Check(conflicted.Blockers.Any(s => s.Contains("FIPS and BitLocker", StringComparison.Ordinal)), "preview exposes mandatory FIPS conflict");
Check(string.Equals(preview.Items.Single(r => string.Equals(r.Id, "L001", StringComparison.Ordinal)).Status, "Unknown / unreadable", StringComparison.Ordinal), "preview missing observation");
Check(string.Equals(preview.Items.Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal)).Status, "Configuration matches; effect not verified", StringComparison.Ordinal), "preview separates enforcement");
try
{
    SelectionPreview.Build(records, new HashSet<string>(StringComparer.Ordinal) { "R999" }, 26300, new Dictionary<string, (string, bool, string, bool)>(StringComparer.Ordinal));
    throw new InvalidOperationException("unknown selected accepted");
}
catch (InvalidDataException)
{
    Check(condition: true, "preview rejects unknown selected ID");
}

Console.WriteLine(messages.GetString("PreviewSummary", System.Globalization.CultureInfo.CurrentUICulture));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {SelectionReconciliationChecks.Run()} selection reconciliation checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {RegistryNumericChecks.Run()} registry numeric checks."));
