// <copyright file="LegacyShapeContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using System.Text;
using Xunit;

/// <summary>Checks the accepted shape and rejection of ambiguous or excessively nested legacy snapshot fixtures.</summary>
public sealed class LegacyShapeContracts
{
    /// <summary>Checks inspection of a valid synthetic snapshot.</summary>
    [Fact]
    public void ValidSnapshotRemainsReadable()
    {
        var result = LegacyPriorReport.Inspect(Encoding.UTF8.GetBytes(Fixture()), Catalog.LoadEmbedded());
        Assert.Single(result.Items);
        Assert.True(result.Items[0].Inspected);
        Assert.Equal("Minimum", result.Header.Preset);
        Assert.Equal("Custom", result.Header.Mode);
    }

    /// <summary>Uses validated catalog identities without enumerating untrusted reference data a second time.</summary>
    [Fact]
    public void LegacyInspectionDoesNotReenumerateCallerCatalog()
    {
        var catalog = new SingleEnumerationCatalog(Catalog.LoadEmbedded());
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(Fixture()), writable: false);
        var header = LegacyStateInspection.Inspect(input, catalog);
        Assert.Contains("R001", header.DesiredIds, StringComparer.Ordinal);
        Assert.Equal(1, catalog.EnumerationCount);
    }

    /// <summary>Rejects a duplicate catalog identity before describing any legacy recovery population.</summary>
    [Fact]
    public void DuplicatedReferenceCatalogCannotValidateLegacyState()
    {
        var original = Catalog.LoadEmbedded();
        var duplicate = original.Append(original[0]).ToArray();
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(Fixture()), writable: false);
        Assert.Throws<InvalidDataException>(() => LegacyStateInspection.Inspect(input, duplicate));
    }

    /// <summary>Rejects altered control metadata despite a syntactically valid recorded catalog digest and unchanged IDs.</summary>
    /// <param name="field">The intentionally altered admitted-catalog property.</param>
    [Theory]
    [InlineData("Key")]
    [InlineData("Value")]
    [InlineData("Kind")]
    [InlineData("Label")]
    [InlineData("Tier")]
    public void AlteredReferenceCatalogCannotInspectLegacyState(string field)
    {
        var rows = Catalog.LoadEmbedded().ToArray();
        rows[0] = field switch
        {
            "Key" => rows[0] with { Key = "untrusted registry path" },
            "Value" => rows[0] with { Value = "DWORD:2147483647" },
            "Kind" => rows[0] with { Kind = "Local" },
            "Label" => rows[0] with { Label = "Forged policy identity" },
            "Tier" => rows[0] with { Tier = "Untrusted" },
            _ => throw new InvalidOperationException("Unknown fixture mutation."),
        };
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(Fixture()), writable: false);
        Assert.Throws<InvalidDataException>(() => LegacyStateInspection.Inspect(input, rows));
    }

    /// <summary>Rejects a null catalog record before accepting externally supplied legacy state.</summary>
    [Fact]
    public void MissingReferenceCatalogEntryCannotInspectLegacyState()
    {
        var rows = Catalog.LoadEmbedded().ToArray();
        rows.SetValue(null, 0);
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(Fixture()), writable: false);
        Assert.Throws<InvalidDataException>(() => LegacyStateInspection.Inspect(input, rows));
    }

    /// <summary>Rejects null legacy-state inputs and reference catalogs explicitly.</summary>
    [Fact]
    public void MissingLegacyStateInputOrCatalogCannotValidate()
    {
        var bytes = Encoding.UTF8.GetBytes(Fixture());
        Assert.Throws<ArgumentNullException>(() => LegacyStateInspection.Inspect(null!, Catalog.LoadEmbedded()));
        using var input = new MemoryStream(bytes, writable: false);
        Assert.Throws<ArgumentNullException>(() => LegacyStateInspection.Inspect(input, null!));
    }

    /// <summary>Checks rejection of ambiguous duplicate containers in a modified fixture.</summary>
    /// <param name="original">The original fixture fragment.</param>
    /// <param name="replacement">The duplicate-container fixture fragment.</param>
    [Theory]
    [InlineData("</MS></Obj></Objs>", "</MS></Obj><Obj/></Objs>")]
    [InlineData("</MS></Obj></Objs>", "</MS><MS/></Obj></Objs>")]
    [InlineData("<LST><S>R001</S></LST>", "<LST><S>R001</S></LST><LST/>")]
    [InlineData("</DCT></Obj></MS>", "</DCT><DCT/></Obj></MS>")]
    [InlineData("</DCT></Obj></En></DCT></Obj></MS>", "</DCT><DCT/></Obj></En></DCT></Obj></MS>")]
    [InlineData("</DCT></Obj></En></DCT></Obj></En>", "</DCT><DCT/></Obj></En></DCT></Obj></En>")]
    [InlineData("<LST><S>A</S></LST>", "<LST><S>A</S></LST><LST/>")]
    public void DuplicateContainersRejected(string original, string replacement)
    {
        string input = Fixture().Replace(original, replacement, StringComparison.Ordinal);
        Assert.NotEqual(Fixture(), input, StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() => LegacyPriorReport.Inspect(Encoding.UTF8.GetBytes(input), Catalog.LoadEmbedded()));
    }

    /// <summary>Rejects unrecognized, duplicated and malformed legacy control identities and registry prior fields.</summary>
    /// <param name="variant">The untrusted legacy snapshot mutation.</param>
    [Theory]
    [InlineData("desired-case")]
    [InlineData("desired-duplicate")]
    [InlineData("managed-case")]
    [InlineData("managed-unknown")]
    [InlineData("registry-prior-duplicate")]
    [InlineData("registry-prior-invalid-name")]
    public void MalformedLegacyControlPopulationFailsClosed(string variant)
    {
        var original = Fixture();
        const string desired = "<LST><S>R001</S></LST>";
        const string managed = "<S N=\"Key\">R001</S><Obj N=\"Value\">";
        const string registryPrior = "<En><S N=\"Key\">Prior</S><S N=\"Value\">CLEAR</S></En>";
        string old = variant switch
        {
            "desired-case" or "desired-duplicate" => desired,
            "managed-case" or "managed-unknown" => managed,
            "registry-prior-duplicate" or "registry-prior-invalid-name" => registryPrior,
            _ => throw new InvalidOperationException("Unknown malformed legacy state fixture."),
        };
        string replacement = variant switch
        {
            "desired-case" => "<LST><S>r001</S></LST>",
            "desired-duplicate" => "<LST><S>R001</S><S>R001</S></LST>",
            "managed-case" => "<S N=\"Key\">r001</S><Obj N=\"Value\">",
            "managed-unknown" => "<S N=\"Key\">R999</S><Obj N=\"Value\">",
            "registry-prior-duplicate" => registryPrior + registryPrior,
            "registry-prior-invalid-name" => "<En><S N=\"Key\">Unknown</S><S N=\"Value\">CLEAR</S></En>",
            _ => throw new InvalidOperationException("Unknown malformed legacy state fixture."),
        };
        Assert.Contains(old, original, StringComparison.Ordinal);
        var tampered = original.Replace(old, replacement, StringComparison.Ordinal);
        Assert.NotEqual(original, tampered, StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() =>
            LegacyPriorReport.Inspect(Encoding.UTF8.GetBytes(tampered), Catalog.LoadEmbedded()));
    }

    /// <summary>Checks rejection of the excessively nested fixture.</summary>
    [Fact]
    public void ExcessiveNestingRejected()
    {
        string nested = string.Concat(Enumerable.Repeat("<Obj>", 70)) + string.Concat(Enumerable.Repeat("</Obj>", 70));
        string input = Fixture().Replace("<S>A</S>", nested, StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => LegacyPriorReport.Inspect(Encoding.UTF8.GetBytes(input), Catalog.LoadEmbedded()));
    }

    /// <summary>Rejects malformed registry snapshot keys without treating the legacy state as valid recovery evidence.</summary>
    /// <param name="variant">The invalid nested live-snapshot dictionary shape.</param>
    [Theory]
    [InlineData("wrong-key-node")]
    [InlineData("unknown-field")]
    public void MalformedLiveSnapshotDictionaryCannotBeTrusted(string variant)
    {
        const string original = "<En><S N=\"Key\">Exists</S><B N=\"Value\">true</B></En>";
        string replacement = variant switch
        {
            "wrong-key-node" => "<En><I32 N=\"Key\">1</I32><B N=\"Value\">true</B></En>",
            "unknown-field" => "<En><S N=\"Key\">Unexpected</S><B N=\"Value\">true</B></En>",
            _ => throw new InvalidOperationException("Unexpected invalid snapshot variant."),
        };

        var initial = Fixture();
        Assert.True(initial.Contains(original, StringComparison.Ordinal));
        var tampered = initial.Replace(original, replacement, StringComparison.Ordinal);
        Assert.NotEqual(initial, tampered, StringComparer.Ordinal);
        var exception = Assert.Throws<InvalidDataException>(() =>
            LegacyPriorReport.Inspect(Encoding.UTF8.GetBytes(tampered), Catalog.LoadEmbedded()));
        Assert.Equal(string.Equals(variant, "wrong-key-node", StringComparison.Ordinal) ? "Invalid snapshot dictionary." : "Invalid snapshot fields.", exception.Message);
    }

    /// <summary>Checks acceptance of a valid adapter dictionary and rejection of ambiguous legacy dictionary entries.</summary>
    /// <param name="variant">The intentionally altered dictionary entry.</param>
    /// <param name="accepted">Whether the fixture must pass read-only inspection.</param>
    [Theory]
    [InlineData("valid", true)]
    [InlineData("duplicate-kind", false)]
    [InlineData("invalid-key-element", false)]
    [InlineData("missing-value-name", false)]
    [InlineData("duplicate-adapter", false)]
    public void ComplexPriorDictionaryRequiresWellFormedEntries(string variant, bool accepted)
    {
        const string kindField = "<En><S N=\"Key\">Kind</S><S N=\"Value\">Local</S></En>";
        const string priorField = "<En><S N=\"Key\">Prior</S><S N=\"Value\">Adapter snapshot</S></En>";
        const string adapter = "<Obj><DCT><En><S N=\"Key\">Id</S><S N=\"Value\">70c92db5-861f-46d7-a905-6ab860db120a</S></En><En><S N=\"Key\">Option</S><U32 N=\"Value\">2</U32></En></DCT></Obj>";
        var original = ComplexFixture(kindField, priorField, adapter);
        var modified = variant switch
        {
            "valid" => original,
            "duplicate-kind" => original.Replace(kindField, kindField + kindField, StringComparison.Ordinal),
            "invalid-key-element" => original.Replace(kindField, kindField.Replace("<S N=\"Key\">", "<I32 N=\"Key\">", StringComparison.Ordinal).Replace("</S><S N=\"Value\">", "</I32><S N=\"Value\">", StringComparison.Ordinal), StringComparison.Ordinal),
            "missing-value-name" => original.Replace(priorField, priorField.Replace("N=\"Value\"", "N=\"Wrong\"", StringComparison.Ordinal), StringComparison.Ordinal),
            "duplicate-adapter" => original.Replace("<LST>" + adapter + "</LST>", "<LST>" + adapter + adapter + "</LST>", StringComparison.Ordinal),
            _ => throw new InvalidOperationException("Unknown legacy dictionary fixture."),
        };
        if (accepted)
        {
            var inspected = Assert.Single(LegacyComplexPrior.Inspect(Encoding.UTF8.GetBytes(modified), Catalog.LoadEmbedded()));
            Assert.Equal("L002", inspected.Id);
            Assert.Equal(2U, Assert.Single(inspected.Adapters!).Option);
        }
        else
        {
            Assert.NotEqual(original, modified, StringComparer.Ordinal);
            Assert.Throws<InvalidDataException>(() => LegacyComplexPrior.Inspect(Encoding.UTF8.GetBytes(modified), Catalog.LoadEmbedded()));
        }
    }

    /// <summary>Accepts supported scalar prior values without attributing restoration authority.</summary>
    /// <param name="id">The admitted reference control identity.</param>
    /// <param name="prior">The synthetic recorded prior value.</param>
    /// <param name="expected">The expected inspection disposition.</param>
    [Theory]
    [InlineData("S001", "", PriorStatus.EmptyOrAbsent)]
    [InlineData("S001", "42", PriorStatus.ScalarInspected)]
    [InlineData("S010", "*S-1-5-32-544", PriorStatus.ScalarInspected)]
    [InlineData("S010", "Everyone", PriorStatus.UnresolvedPrincipal)]
    [InlineData("L001", "Disabled", PriorStatus.ScalarInspected)]
    public void AdmittedScalarPriorCasesRemainReadable(string id, string prior, PriorStatus expected)
    {
        using var input = new MemoryStream(ScalarState(id, prior), writable: false);
        var result = Assert.Single(LegacyScalarPrior.Inspect(input, Catalog.LoadEmbedded()));
        Assert.Equal(id, result.Id);
        Assert.Equal(expected, result.Status);
        Assert.Equal(expected == PriorStatus.EmptyOrAbsent ? null : prior, result.Value);
    }

    /// <summary>Rejects malformed security and SMB feature scalar priors.</summary>
    /// <param name="id">The admitted reference control identity.</param>
    /// <param name="prior">The invalid prior text.</param>
    [Theory]
    [InlineData("S001", "unqualified")]
    [InlineData("L001", "unqualified")]
    public void MalformedScalarPriorCannotBeTrusted(string id, string prior)
    {
        using var input = new MemoryStream(ScalarState(id, prior), writable: false);
        Assert.Throws<InvalidDataException>(() => LegacyScalarPrior.Inspect(input, Catalog.LoadEmbedded()));
    }

    /// <summary>Checks the distinct supported registry-policy prior encodings, including absent versus present CLEAR.</summary>
    /// <param name="prior">The encoded prior value.</param>
    /// <param name="hadPolicy">Whether policy was present before capture.</param>
    /// <param name="inspected">Whether the encoding is independently inspectable.</param>
    [Theory]
    [InlineData("DWORD:42", true, true)]
    [InlineData("QWORD:4294967296", true, true)]
    [InlineData("SZ:fixture", true, true)]
    [InlineData("EXSZ:fixture", true, true)]
    [InlineData("DELETE", true, true)]
    [InlineData("CLEAR", false, true)]
    [InlineData("CLEAR", true, false)]
    public void RegistryPriorEncodingsRetainTheirDistinctDispositions(string prior, bool hadPolicy, bool inspected)
    {
        using var input = new MemoryStream(RegistryState(prior, hadPolicy), writable: false);
        var result = Assert.Single(LegacyRegistryPrior.InspectTyped(input, Catalog.LoadEmbedded()));
        Assert.Equal("R001", result.Id);
        Assert.Equal(prior, result.PolicyValue);
        Assert.Equal(hadPolicy, result.HadPolicy);
        Assert.Equal(inspected, result.PolicyEncodingInspected);
        Assert.True(result.HasLiveSnapshot);
        Assert.Equal("fixture", result.Snapshot!.Value);
    }

    /// <summary>Rejects invalid encoded numeric and UTF-16 prior values before any restoration is authorized.</summary>
    /// <param name="prior">The deliberately malformed prior.</param>
    [Theory]
    [InlineData("DWORD:4294967296")]
    [InlineData("QWORD:unqualified")]
    [InlineData("SZ:_xD800_")]
    [InlineData("SZ:_xDE00_")]
    public void InvalidRegistryPriorEncodingsFailClosed(string prior)
    {
        using var input = new MemoryStream(RegistryState(prior, hadPolicy: true), writable: false);
        Assert.Throws<InvalidDataException>(() => LegacyRegistryPrior.InspectTyped(input, Catalog.LoadEmbedded()));
    }

    /// <summary>Checks single-pass escaped CLIXML decoding, including a valid surrogate pair.</summary>
    /// <param name="prior">The encoded legacy value.</param>
    /// <param name="decoded">The expected single-pass result.</param>
    [Theory]
    [InlineData("SZ:_x0041_", "SZ:A")]
    [InlineData("SZ:_xD83D__xDE00_", "SZ:😀")]
    [InlineData("SZ:_x005F_x0041_", "SZ:_x0041_")]
    public void EncodedStringPriorIsDecodedOnce(string prior, string decoded)
    {
        using var input = new MemoryStream(RegistryState(prior, hadPolicy: true), writable: false);
        var result = Assert.Single(LegacyRegistryPrior.InspectTyped(input, Catalog.LoadEmbedded()));
        Assert.Equal(decoded, result.PolicyValue);
        Assert.True(result.PolicyEncodingInspected);
    }

    private static byte[] ScalarState(string id, string prior)
    {
        var row = Catalog.LoadEmbedded().Single(x => string.Equals(x.Id, id, StringComparison.Ordinal));
        return State(id, TextField("Kind", row.Kind) + TextField("Prior", prior));
    }

    private static byte[] RegistryState(string prior, bool hadPolicy)
    {
        var live = $"""<En><S N="Key">Live</S><Obj N="Value"><DCT>{BooleanField("Exists", value: true)}{TextField("Kind", "String")}{TextField("Value", "fixture")}</DCT></Obj></En>""";
        var fields = TextField("Kind", "Registry") + TextField("Prior", prior) +
            BooleanField("HadPolicy", hadPolicy) + live;
        return State("R001", fields);
    }

    private static string TextField(string name, string value) => $"""<En><S N="Key">{name}</S><S N="Value">{value}</S></En>""";

    private static string BooleanField(string name, bool value) => $"""<En><S N="Key">{name}</S><B N="Value">{(value ? "true" : "false")}</B></En>""";

    private static byte[] State(string id, string fields) => Encoding.UTF8.GetBytes($"""
        <Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>
        <I32 N="Schema">1</I32><S N="CatalogHash">{Catalog.ExpectedHash}</S>
        <B N="Pending">true</B><S N="Preset">Minimum</S><S N="Mode">Custom</S><S N="RunDir">fixture</S>
        <Obj N="Desired"><LST><S>{id}</S></LST></Obj>
        <Obj N="Managed"><DCT><En><S N="Key">{id}</S><Obj N="Value"><DCT>{fields}</DCT></Obj></En></DCT></Obj>
        </MS></Obj></Objs>
        """);

    private static string ComplexFixture(string kindField, string priorField, string adapter) => $"""
        <Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>
        <I32 N="Schema">1</I32><S N="CatalogHash">{Catalog.ExpectedHash}</S><B N="Pending">true</B>
        <S N="Preset">Minimum</S><S N="Mode">Custom</S><S N="RunDir">fixture</S>
        <Obj N="Desired"><LST><S>L002</S></LST></Obj>
        <Obj N="Managed"><DCT><En><S N="Key">L002</S><Obj N="Value"><DCT>
        {kindField}{priorField}<En><S N="Key">Adapters</S><Obj N="Value"><LST>{adapter}</LST></Obj></En>
        </DCT></Obj></En></DCT></Obj></MS></Obj></Objs>
        """;

    private static string Fixture() => $"""
        <Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>
        <I32 N="Schema">1</I32><S N="CatalogHash">{Catalog.ExpectedHash}</S><B N="Pending">false</B>
        <S N="Preset">Minimum</S><S N="Mode">Custom</S><S N="RunDir">fixture</S>
        <Obj N="Desired"><LST><S>R001</S></LST></Obj>
        <Obj N="Managed"><DCT><En><S N="Key">R001</S><Obj N="Value"><DCT>
        <En><S N="Key">Kind</S><S N="Value">Registry</S></En>
        <En><S N="Key">Prior</S><S N="Value">CLEAR</S></En>
        <En><S N="Key">HadPolicy</S><B N="Value">false</B></En>
        <En><S N="Key">Live</S><Obj N="Value"><DCT>
        <En><S N="Key">Exists</S><B N="Value">true</B></En>
        <En><S N="Key">Kind</S><S N="Value">MultiString</S></En>
        <En><S N="Key">Value</S><Obj N="Value"><LST><S>A</S></LST></Obj></En>
        </DCT></Obj></En></DCT></Obj></En></DCT></Obj></MS></Obj></Objs>
        """;

    private sealed class SingleEnumerationCatalog(IReadOnlyList<CatalogEntry> rows) : IReadOnlyList<CatalogEntry>
    {
        public int EnumerationCount { get; private set; }

        public int Count => rows.Count;

        public CatalogEntry this[int index] => rows[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            if (++this.EnumerationCount != 1)
            {
                throw new InvalidOperationException("Untrusted catalog must not be enumerated again.");
            }

            return rows.GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
