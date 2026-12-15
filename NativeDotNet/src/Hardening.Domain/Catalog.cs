using System.Collections.Frozen;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Hardening.Domain;

public sealed record CatalogEntry
{
    public required string Id { get; init; }
    public required string Kind { get; init; }
    public required string Category { get; init; }
    public required string Topic { get; init; }
    public required string Label { get; init; }
    public required string Scope { get; init; }
    public required string Key { get; init; }
    public required string Name { get; init; }
    public required string Value { get; init; }
    public required string Tier { get; init; }
    public required string Page { get; init; }
    public string? Reference { get; init; }
    public string? Pros { get; init; }
    public string? Cons { get; init; }
    public string? Evidence { get; init; }
    public int? MinBuild { get; init; }
    public bool CustomOnly { get; init; }
    public bool Applicable(int build) => MinBuild is null || build >= MinBuild;
    [JsonIgnore]
    public string EffectiveDesired => Id switch {
        "L001" => "Disabled", "L002" => "Disabled on adapters",
        "L003" => "WPAD entry present", _ => Value
    };
    [JsonIgnore]
    public uint RegistryDword => Kind == "Registry" && Value.StartsWith("DWORD:", StringComparison.Ordinal)
        ? uint.Parse(Value.AsSpan(6), NumberStyles.None, CultureInfo.InvariantCulture)
        : throw new InvalidOperationException("Not a registry DWORD.");
}
public static class Catalog
{
    public const string ExpectedHash = "2072a5b4a00838d8cdafcaa5694edb03925450e13f284ceadcf4742e832cfe88";
    private static readonly FrozenSet<string> CustomIds = new[]{"R105","R112","R131","R219","C001"}.ToFrozenSet(StringComparer.Ordinal);
    public static IReadOnlyList<CatalogEntry> LoadEmbedded()
    {
        using var stream = typeof(Catalog).Assembly.GetManifestResourceStream("Hardening.Catalog.json")
            ?? throw new InvalidDataException("Embedded catalog missing.");
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        var bytes = memory.ToArray();
        if (!Convert.ToHexStringLower(SHA256.HashData(bytes)).Equals(ExpectedHash, StringComparison.Ordinal))
            throw new InvalidDataException("Embedded catalog hash mismatch.");
        return Parse(bytes);
    }
    public static IReadOnlyList<CatalogEntry> Parse(ReadOnlyMemory<byte> bytes)
    {
        if (bytes.Length > 1_000_000) throw new InvalidDataException("Catalog size exceeds limit.");
        if (bytes.Span.StartsWith(new byte[]{239,187,191})) bytes=bytes[3..];
        using var document = JsonDocument.Parse(bytes);
        if (document.RootElement.ValueKind != JsonValueKind.Array || document.RootElement.GetArrayLength()!=342)
            throw new InvalidDataException("Expected 342 flat catalog records.");
        foreach (var row in document.RootElement.EnumerateArray())
        {
            if (row.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Expected catalog object.");
            var keys = new HashSet<string>(StringComparer.Ordinal);
            foreach(var property in row.EnumerateObject())
                if (!keys.Add(property.Name)) throw new InvalidDataException("Duplicate catalog property.");
        }
        var records = JsonSerializer.Deserialize<CatalogEntry[]>(bytes.Span,
            new JsonSerializerOptions { UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow, RespectNullableAnnotations=true })
            ?? throw new InvalidDataException("Catalog is null.");
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach(var row in records)
        {
            if (row.Id.Length!=4 || !ids.Add(row.Id) || string.IsNullOrWhiteSpace(row.Label)
                || row.Kind is not ("Registry" or "Security" or "Audit" or "Local")
                || row.Scope is not ("Computer" or "User") || row.Tier is not ("Minimum" or "Medium" or "Maximal")
                || row.MinBuild is <=0 || row.CustomOnly != CustomIds.Contains(row.Id))
                throw new InvalidDataException("Invalid catalog record: "+row.Id);
            if (row.Kind=="Registry") {
                if (row.Value.StartsWith("DWORD:",StringComparison.Ordinal)) _=row.RegistryDword;
                else if (!row.Value.StartsWith("SZ:",StringComparison.Ordinal)) throw new InvalidDataException("Invalid registry value kind.");
            }
            if (row.Kind=="Audit" && (!Guid.TryParse(row.Key,out _) || row.Value is not ("0" or "1" or "2" or "3")))
                throw new InvalidDataException("Invalid audit record.");
        }
        if (records.Count(r=>r.Kind=="Registry")!=287 || records.Count(r=>r.Kind=="Security")!=33 ||
            records.Count(r=>r.Kind=="Audit")!=19 || records.Count(r=>r.Kind=="Local")!=3 ||
            records.Count(r=>r.CustomOnly)!=5) throw new InvalidDataException("Catalog population mismatch.");
        return Array.AsReadOnly(records);
    }
}
public enum Preset { Minimum, Medium, Maximal }
public static class Selection
{
    public static IReadOnlySet<string> ForPreset(IEnumerable<CatalogEntry> records, Preset preset, int build) =>
        records.Where(r=>!r.CustomOnly && r.Applicable(build) &&
            (r.Tier=="Minimum" || (preset!=Preset.Minimum && r.Tier=="Medium") ||
             (preset==Preset.Maximal && r.Tier=="Maximal"))).Select(r=>r.Id).ToFrozenSet(StringComparer.Ordinal);
    public static IReadOnlyList<string> Warnings(IReadOnlyList<CatalogEntry> records, IReadOnlySet<string> selected)
    {
        var result = new List<string>();
        if (records.Any(r=>r.Topic=="ASR" && r.Name!="ExploitGuard_ASR_Rules" && selected.Contains(r.Id)) && !selected.Contains("R001"))
            result.Add("ASR rules selected without the ASR master switch.");
        if(records.Any(r=>r.Kind=="Audit" && selected.Contains(r.Id)) && !selected.Contains("R084"))
            result.Add("Advanced audit selected without the legacy audit override.");
        if(selected.Contains("R168") ^ selected.Contains("R167")) result.Add("PowerShell script-policy settings form a compound policy.");
        var bitlocker=records.Where(r=>r.Topic=="BitLocker").ToArray();
        var count=bitlocker.Count(r=>selected.Contains(r.Id));
        if(count>0 && count<bitlocker.Length) result.Add("Partial BitLocker settings: check dependencies and recovery configuration.");
        if(selected.Contains("R219") && new[]{"R105","R112","R131"}.Any(selected.Contains))
            result.Add("INVALID COMBINATION: FIPS and BitLocker password/passphrase options cannot be selected together.");
        if(selected.Contains("C001")) result.Add("CUSTOM ONLY: IPv6 disable is not recommended by Microsoft; reboot required.");
        if(selected.Contains("C002") || selected.Contains("C003")) result.Add("FONT CONTROLS: test private-font applications and reboot.");
        if(selected.Contains("R252")) result.Add("Device lockout can force BitLocker recovery; verify offline recovery keys.");
        if(selected.Contains("L003")) result.Add("WPAD mitigation can break automatic proxy discovery.");
        return result.AsReadOnly();
    }
}