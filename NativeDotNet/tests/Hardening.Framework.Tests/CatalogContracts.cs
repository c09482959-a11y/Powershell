// <copyright file="CatalogContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections.Frozen;
using System.Text;
using Xunit;

/// <summary>Checks the catalog selection, numeric representation and flat input contracts.</summary>
public sealed class CatalogContracts
{
    /// <summary>Checks the expected preset population and exclusion of custom-only controls.</summary>
    /// <param name="preset">The preset fixture tier.</param>
    /// <param name="expected">The expected selected population.</param>
    [Theory]
    [InlineData(Preset.Minimum, 73)]
    [InlineData(Preset.Medium, 193)]
    [InlineData(Preset.Maximal, 337)]
    public void PresetsPreserveExactPopulationAndExclusions(Preset preset, int expected)
    {
        var catalog = Catalog.LoadEmbedded();
        var ids = Selection.ForPreset(catalog, preset, 26300);
        Assert.Equal(expected, ids.Count);
        Assert.DoesNotContain(catalog, row => row.CustomOnly && ids.Contains(row.Id));
    }

    /// <summary>Rejects missing or invalid OS build identifiers before reporting any controls as applicable.</summary>
    /// <param name="build">The unsupported build fixture.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void UnverifiedWindowsBuildNeverQualifiesControls(int build)
    {
        var records = Catalog.LoadEmbedded();
        Assert.All(records, row => Assert.False(row.Applicable(build)));
        Assert.Empty(Selection.ForPreset(records, Preset.Maximal, build));
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        var plan = SelectionReconciliation.Build(records, selected, selected, pending: false, build: build);
        Assert.Contains(plan.Blockers, reason => reason.Contains("unsupported build", StringComparison.Ordinal));
    }

    /// <summary>Checks acceptance and parsed values of numeric representations within the requested width.</summary>
    /// <param name="text">The numeric input fixture.</param>
    /// <param name="bits">The requested bit width.</param>
    /// <param name="expected">The expected parse success indicator.</param>
    /// <param name="number">The expected numeric value for a successful parse.</param>
    [Theory]
    [InlineData("0xFFFFFFFF", 32, true, 4294967295UL)]
    [InlineData("4294967296", 32, false, 0UL)]
    [InlineData("0xffffffffffffffff", 64, true, ulong.MaxValue)]
    [InlineData("18446744073709551616", 64, false, 0UL)]
    [InlineData("-1", 32, false, 0UL)]
    [InlineData("0x", 64, false, 0UL)]
    [InlineData("1", -1, false, 0UL)]
    [InlineData("1", 0, false, 0UL)]
    [InlineData("1", 16, false, 0UL)]
    [InlineData("1", 31, false, 0UL)]
    [InlineData("1", 33, false, 0UL)]
    [InlineData("1", 63, false, 0UL)]
    [InlineData("1", 65, false, 0UL)]
    public void NumericRepresentationsRespectWidth(string text, int bits, bool expected, ulong number)
    {
        Assert.Equal(expected, RegistryPolicyScalar.TryUnsigned(text, bits, out var value));
        if (expected)
        {
            Assert.Equal(number, value);
        }
    }

    /// <summary>Checks typed QWORD equivalence, width boundaries and rejection of ambiguous representations.</summary>
    /// <param name="actual">The observed typed value.</param>
    /// <param name="desired">The configured typed value.</param>
    /// <param name="expected">Whether the values compare equal.</param>
    [Theory]
    [InlineData("QWORD:0x1", "QWORD:1", true)]
    [InlineData("QWORD:0XFFFFFFFFFFFFFFFF", "QWORD:18446744073709551615", true)]
    [InlineData("QWORD:18446744073709551616", "QWORD:18446744073709551616", false)]
    [InlineData("QWORD:-1", "QWORD:18446744073709551615", false)]
    [InlineData("QWORD:0x", "QWORD:0x", false)]
    [InlineData("QWORD:1", "DWORD:1", false)]
    [InlineData("QWORD:1", "QWORD:2", false)]
    public void RegistryQwordComparisonIsTypedAndBounded(string actual, string desired, bool expected)
    {
        var row = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal)) with { Value = "QWORD:1" };
        Assert.Equal(expected, PolicyComparison.Equal(row, actual, desired));
    }

    /// <summary>Checks that QWORD normalization does not certify actual enforcement.</summary>
    [Fact]
    public void RegistryQwordStatusRetainsEnforcementUncertainty()
    {
        var row = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal)) with { Value = "QWORD:1" };
        var status = PolicyComparison.Status(row, applicable: true, selected: true, policyKnown: true, policy: "QWORD:0x1", liveKnown: true, live: "QWORD:1");
        Assert.Equal("Configuration matches; effect not verified", status);
    }

    /// <summary>Rejects duplicate, ambiguous or out-of-range user-right assignments rather than reporting a policy match.</summary>
    /// <param name="actual">The observed rights assignment.</param>
    /// <param name="desired">The target rights assignment.</param>
    /// <param name="expected">Whether the exact canonical sets match.</param>
    [Theory]
    [InlineData("*S-1-5-19,*S-1-5-32-544", "*S-1-5-32-544,*S-1-5-19", true)]
    [InlineData("*S-1-5-19,*S-1-5-19", "*S-1-5-19,*S-1-5-19", false)]
    [InlineData("*S-1-5-19", "*S-1-5-19,*S-1-5-19", false)]
    [InlineData("*S-1-05-19", "*S-1-05-19", false)]
    [InlineData("*S-1-5-bad", "*S-1-5-bad", false)]
    [InlineData("S-1-5-19", "S-1-5-19", false)]
    [InlineData("*S-1-5-19,", "*S-1-5-19,", false)]
    [InlineData("*S-1-281474976710656-1", "*S-1-281474976710656-1", false)]
    [InlineData("*S-1-5-4294967296", "*S-1-5-4294967296", false)]
    [InlineData("*S-1-5", "*S-1-5", false)]
    [InlineData("", "", true)]
    [InlineData("*S-1-5-19, *S-1-5-32-544", "*S-1-5-32-544,*S-1-5-19", true)]
    public void UserRightsMatchOnlyUniqueCanonicalSidSets(string actual, string desired, bool expected)
    {
        var row = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "S011", StringComparison.Ordinal));
        Assert.Equal(expected, PolicyComparison.Equal(row, actual, desired));
    }

    /// <summary>Rejects oversized privilege-right comparisons before parsing untrusted assignments.</summary>
    [Fact]
    public void OversizedPrivilegeRightsNeverMatch()
    {
        var row = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "S011", StringComparison.Ordinal));
        var oversized = new string('7', 65_537);
        Assert.False(PolicyComparison.Equal(row, oversized, oversized));
    }

    /// <summary>Checks that an unknown managed baseline yields blockers rather than restoration actions.</summary>
    [Fact]
    public void UnknownManagedBaselineNeverInventsRestoreActions()
    {
        var plan = SelectionReconciliation.Build(Catalog.LoadEmbedded(), new HashSet<string>(StringComparer.Ordinal) { "R001" }, managed: null, pending: true, 26300);
        Assert.Empty(plan.Controls);
        Assert.Contains(plan.Blockers, text => text.StartsWith("Pending", StringComparison.Ordinal));
        Assert.Contains(plan.Blockers, text => text.StartsWith("Managed policy IDs unavailable", StringComparison.Ordinal));
    }

    /// <summary>Rejects unknown and case-aliased IDs from desired and recorded managed identity sets.</summary>
    /// <param name="variant">The invalid identity set and identifier to test.</param>
    [Theory]
    [InlineData("managed-unknown")]
    [InlineData("managed-case-aliased")]
    [InlineData("selected-unknown")]
    [InlineData("selected-case-aliased")]
    public void UnknownSelectedOrManagedControlIdentityIsRejected(string variant)
    {
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        var managed = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        switch (variant)
        {
            case "managed-unknown":
                managed.Add("R999");
                break;
            case "managed-case-aliased":
                managed.Add("r001");
                break;
            case "selected-unknown":
                selected.Add("R999");
                break;
            case "selected-case-aliased":
                selected.Add("r001");
                break;
            default:
                throw new InvalidOperationException("Unexpected invalid control identity.");
        }

        Assert.Throws<InvalidDataException>(() =>
            SelectionReconciliation.Build(Catalog.LoadEmbedded(), selected, managed, pending: false, build: 26300));
    }

    /// <summary>Exposes mandatory recovery and dangerous-selection blockers even when no live observation is available.</summary>
    [Fact]
    public void ReadOnlyPreviewSurfacesMandatoryPreflightBlockers()
    {
        var catalog = Catalog.LoadEmbedded();
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R219", "R105", "R108", "C001" };
        var preview = SelectionPreview.Build(
            catalog,
            selected,
            26300,
            new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal));
        Assert.Equal(4, preview.Items.Count);
        Assert.Contains(preview.Blockers, reason => reason.Contains("FIPS and BitLocker", StringComparison.Ordinal));
        Assert.Contains(preview.Blockers, reason => reason.Contains("Fixed data volume encryption", StringComparison.Ordinal));
        Assert.Contains(preview.Blockers, reason => reason.Contains("PROHIBITED: disabling IPv6 cannot be selected or applied, including Custom.", StringComparison.Ordinal));
        Assert.Contains(preview.Blockers, reason => reason.StartsWith("Managed policy IDs unavailable", StringComparison.Ordinal));
        Assert.Contains(preview.Blockers, reason => reason.Contains("No mutation authorized", StringComparison.Ordinal));
        Assert.All(preview.Items, row => Assert.Equal("Unknown / unreadable", row.Status));
    }

    /// <summary>Rejects an ambiguous catalog before constructing read-only preflight decisions.</summary>
    [Fact]
    public void DuplicateCatalogIdentityNeverGeneratesPreflight()
    {
        var catalog = Catalog.LoadEmbedded();
        var duplicate = catalog.Append(catalog[0]).ToArray();
        var selected = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observed = FrozenDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>.Empty;
        Assert.Throws<InvalidDataException>(() => SelectionPreview.Build(duplicate, selected, 26300, observed));
        Assert.Throws<InvalidDataException>(() => SelectionReconciliation.Build(duplicate, selected, managed: null, pending: false, build: 26300));
    }

    /// <summary>Rejects unknown, case-aliased observations and selected control identities.</summary>
    [Fact]
    public void InvalidReadOnlyPreviewInputsNeverBecomeKnown()
    {
        var catalog = Catalog.LoadEmbedded();
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        var observed = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal)
        {
            ["r001"] = ("DWORD:0", true, "DWORD:0", true),
        };
        Assert.Throws<InvalidDataException>(() => SelectionPreview.Build(catalog, selected, 26300, observed));
        observed.Clear();
        observed["R999"] = ("DWORD:0", true, "DWORD:0", true);
        Assert.Throws<InvalidDataException>(() => SelectionPreview.Build(catalog, selected, 26300, observed));
        observed.Clear();
        selected.Clear();
        selected.Add("r001");
        Assert.Throws<InvalidDataException>(() => SelectionPreview.Build(catalog, selected, 26300, observed));
    }

    /// <summary>Rejects missing preview arguments without returning a partial safety classification.</summary>
    [Fact]
    public void NullPreviewInputsAreRejected()
    {
        var catalog = Catalog.LoadEmbedded();
        IReadOnlySet<string> selected = FrozenSet<string>.Empty;
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observed = FrozenDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>.Empty;
        Assert.Throws<ArgumentNullException>(() => SelectionPreview.Build(null!, selected, 26300, observed));
        Assert.Throws<ArgumentNullException>(() => SelectionPreview.Build(catalog, null!, 26300, observed));
        Assert.Throws<ArgumentNullException>(() => SelectionPreview.Build(catalog, selected, 26300, null!));
    }

    /// <summary>Checks rejection of a nested catalog array.</summary>
    [Fact]
    public void NestedCatalogIsRejected()
    {
        Assert.Throws<InvalidDataException>(() => Catalog.Parse("[[]]"u8.ToArray()));
    }

    /// <summary>Rejects truncated and mismatched UTF-8 markers as malformed JSON.</summary>
    /// <param name="hex">The malformed byte prefix in hexadecimal.</param>
    [Theory]
    [InlineData("")]
    [InlineData("EF")]
    [InlineData("EFBB")]
    [InlineData("EFBA00")]
    [InlineData("EFBB00")]
    public void MalformedCatalogPrefixIsRejected(string hex)
    {
        Assert.ThrowsAny<System.Text.Json.JsonException>(() => Catalog.Parse(Convert.FromHexString(hex)));
    }

    /// <summary>Applies identical catalog shape validation with and without a complete UTF-8 marker.</summary>
    /// <param name="hex">An empty JSON array with an optional marker.</param>
    [Theory]
    [InlineData("5B5D")]
    [InlineData("EFBBBF5B5D")]
    public void CatalogMarkerDoesNotChangeShapeValidation(string hex)
    {
        var exception = Assert.Throws<InvalidDataException>(() => Catalog.Parse(Convert.FromHexString(hex)));
        Assert.Equal("Expected 342 flat catalog records.", exception.Message);
    }

    /// <summary>Invalid enum integers cannot map to an approved automatic selection tier.</summary>
    /// <param name="invalid">The invalid tier integer.</param>
    [Theory]
    [InlineData(-1)]
    [InlineData(3)]
    [InlineData(int.MaxValue)]
    public void UnknownPresetCannotChooseARealSecurityTier(int invalid)
    {
        var records = Catalog.LoadEmbedded();
        Assert.Throws<ArgumentOutOfRangeException>(() => Selection.ForPreset(records, (Preset)invalid, 26300));
    }

    /// <summary>Checks missing selection inputs are rejected before evaluating catalog rules.</summary>
    [Fact]
    public void NullSelectionInputsAreRejected()
    {
        var catalog = Catalog.LoadEmbedded();
        IReadOnlySet<string> selected = FrozenSet<string>.Empty;
        Assert.Throws<ArgumentNullException>("records", () => Selection.ForPreset(null!, Preset.Minimum, 26300));
        Assert.Throws<ArgumentNullException>("records", () => Selection.Warnings(null!, selected));
        Assert.Throws<ArgumentNullException>("selected", () => Selection.Warnings(catalog, null!));
    }

    /// <summary>Checks exact warning presence, absence, wording and ordering for read-only selection fixtures.</summary>
    /// <param name="identifiers">Comma-separated fixture selection identifiers.</param>
    /// <param name="expected">Pipe-separated expected warning messages in display order.</param>
    [Theory]
    [InlineData("", "")]
    [InlineData("R001", "")]
    [InlineData("R002", "ASR rules selected without the ASR master switch.")]
    [InlineData("R003", "ASR rules selected without the ASR master switch.")]
    [InlineData("R001,R002", "")]
    [InlineData("A001", "Advanced audit selected without the legacy audit override.")]
    [InlineData("A002", "Advanced audit selected without the legacy audit override.")]
    [InlineData("R084", "")]
    [InlineData("A001,R084", "")]
    [InlineData("R167", "PowerShell script-policy settings form a compound policy.")]
    [InlineData("R168", "PowerShell script-policy settings form a compound policy.")]
    [InlineData("R167,R168", "")]
    [InlineData("R102", "Partial BitLocker settings: check dependencies and recovery configuration.")]
    [InlineData("R219", "")]
    [InlineData("R105", "Partial BitLocker settings: check dependencies and recovery configuration.")]
    [InlineData("R112", "Partial BitLocker settings: check dependencies and recovery configuration.")]
    [InlineData("R131", "Partial BitLocker settings: check dependencies and recovery configuration.")]
    [InlineData("R219,R105", "Partial BitLocker settings: check dependencies and recovery configuration.|INVALID COMBINATION: FIPS and BitLocker password/passphrase options cannot be selected together.")]
    [InlineData("R219,R112", "Partial BitLocker settings: check dependencies and recovery configuration.|INVALID COMBINATION: FIPS and BitLocker password/passphrase options cannot be selected together.")]
    [InlineData("R219,R131", "Partial BitLocker settings: check dependencies and recovery configuration.|INVALID COMBINATION: FIPS and BitLocker password/passphrase options cannot be selected together.")]
    [InlineData("R105,R112,R131", "Partial BitLocker settings: check dependencies and recovery configuration.")]
    [InlineData("C001", "PROHIBITED: IPv6 disable is not selectable in any profile; historical control retained for traceability.")]
    [InlineData("C002", "MAXIMUM ONLY (pending qualification): font controls require application compatibility and reboot testing.")]
    [InlineData("C003", "MAXIMUM ONLY (pending qualification): font controls require application compatibility and reboot testing.")]
    [InlineData("C002,C003", "MAXIMUM ONLY (pending qualification): font controls require application compatibility and reboot testing.")]
    [InlineData("R252", "Device lockout can force BitLocker recovery; verify offline recovery keys.")]
    [InlineData("L003", "WPAD mitigation can break automatic proxy discovery.")]
    [InlineData("R002,A001,R167,R219,R105,C001,C002,R252,L003", "ASR rules selected without the ASR master switch.|Advanced audit selected without the legacy audit override.|PowerShell script-policy settings form a compound policy.|Partial BitLocker settings: check dependencies and recovery configuration.|INVALID COMBINATION: FIPS and BitLocker password/passphrase options cannot be selected together.|PROHIBITED: IPv6 disable is not selectable in any profile; historical control retained for traceability.|MAXIMUM ONLY (pending qualification): font controls require application compatibility and reboot testing.|Device lockout can force BitLocker recovery; verify offline recovery keys.|WPAD mitigation can break automatic proxy discovery.")]
    [InlineData("r002,a001,r167,c001,l003", "")]
    public void SelectionWarningsMatchExactContract(string identifiers, string expected)
    {
        ArgumentNullException.ThrowIfNull(identifiers);
        ArgumentNullException.ThrowIfNull(expected);
        var catalog = Catalog.LoadEmbedded();
        var selected = identifiers.Split(',', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        Assert.Equal(expected.Split('|', StringSplitOptions.RemoveEmptyEntries), Selection.Warnings(catalog, selected));
    }

    /// <summary>Distinguishes partial from complete selection of a catalog topic without changing machine state.</summary>
    [Fact]
    public void CompleteBitLockerTopicDoesNotReportPartialSelection()
    {
        var catalog = Catalog.LoadEmbedded();
        var selected = catalog.Where(row => string.Equals(row.Topic, "BitLocker", StringComparison.Ordinal)).Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        Assert.NotEmpty(selected);
        Assert.Empty(Selection.Warnings(catalog, selected));
    }

    /// <summary>Excludes the master-switch record from the dependent-rule warning independently of its identifier.</summary>
    [Fact]
    public void MasterSwitchRecordAloneDoesNotReportMissingMasterSwitch()
    {
        var catalog = Catalog.LoadEmbedded();
        var master = catalog.Single(row => string.Equals(row.Id, "R001", StringComparison.Ordinal)) with { Id = "fixture-master" };
        var records = new[] { master };
        var selected = new HashSet<string>(StringComparer.Ordinal) { master.Id };
        Assert.Empty(Selection.Warnings(records, selected));
    }

    /// <summary>Checks that catalog parsing enforces its documented maximum size.</summary>
    [Fact]
    public void CatalogSizeLimitIsEnforced()
    {
        var json = System.Text.Json.JsonSerializer.Serialize(Catalog.LoadEmbedded());
        var valid = Encoding.UTF8.GetBytes(json);
        var padded = new byte[1_000_000];
        Array.Fill(padded, (byte)32);
        valid.CopyTo(padded, 0);
        Assert.Equal(342, Catalog.Parse(padded).Count);
        var exception = Assert.Throws<InvalidDataException>(() => Catalog.Parse(new byte[1_000_001]));
        Assert.Equal("Catalog size exceeds limit.", exception.Message);
    }

    /// <summary>Checks that a complete byte-order marker does not change the accepted catalog.</summary>
    [Fact]
    public void CatalogWithCompleteMarkerRetainsRecords()
    {
        var expected = Catalog.LoadEmbedded();
        var bytes = Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(expected));
        var marked = Encoding.UTF8.GetPreamble().Concat(bytes).ToArray();
        Assert.Equal(expected, Catalog.Parse(bytes));
        Assert.Equal(expected, Catalog.Parse(marked));

        // Independently verify the reflection-backed JSON contract for every
        // optional field and the custom-only selection boundary.
        var admittedCustom = expected.Single(row => string.Equals(row.Id, "C001", StringComparison.Ordinal));
        var typedFixture = new CatalogEntry
        {
            Id = admittedCustom.Id,
            Kind = admittedCustom.Kind,
            Category = admittedCustom.Category,
            Topic = admittedCustom.Topic,
            Label = admittedCustom.Label,
            Scope = admittedCustom.Scope,
            Key = admittedCustom.Key,
            Name = admittedCustom.Name,
            Value = admittedCustom.Value,
            Tier = admittedCustom.Tier,
            Page = admittedCustom.Page,
            Reference = "source fixture reference",
            Pros = "fixture benefit",
            Cons = "fixture compatibility restriction",
            Evidence = "fixture evidence reference",
            MinBuild = admittedCustom.MinBuild,
            CustomOnly = admittedCustom.CustomOnly,
        };
        var rehydrated = System.Text.Json.JsonSerializer.Deserialize<CatalogEntry>(
            System.Text.Json.JsonSerializer.Serialize(typedFixture));
        Assert.NotNull(rehydrated);
        Assert.Equal(typedFixture, rehydrated);
        Assert.Equal("source fixture reference", rehydrated.Reference);
        Assert.Equal("fixture benefit", rehydrated.Pros);
        Assert.Equal("fixture compatibility restriction", rehydrated.Cons);
        Assert.Equal("fixture evidence reference", rehydrated.Evidence);
        Assert.True(rehydrated.CustomOnly);
    }

    /// <summary>Rejects malformed flat-array members and duplicate object properties.</summary>
    [Fact]
    public void CatalogRequiresUniqueFlatObjectProperties()
    {
        var json = System.Text.Json.JsonSerializer.Serialize(Catalog.LoadEmbedded());
        var duplicate = json.Insert(2, "\"Id\":\"R001\",");
        var duplicateException = Assert.Throws<InvalidDataException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(duplicate)));
        Assert.Equal("Duplicate catalog property.", duplicateException.Message);
        var array = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsArray();
        array[0] = new System.Text.Json.Nodes.JsonArray();
        var shapeException = Assert.Throws<InvalidDataException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(array.ToJsonString())));
        Assert.Equal("Expected catalog object.", shapeException.Message);
    }

    /// <summary>Checks that malformed catalog records remain rejected without applying any settings.</summary>
    /// <param name="property">The property changed in an isolated JSON fixture.</param>
    /// <param name="value">The invalid fixture value.</param>
    /// <param name="message">The expected validation diagnostic.</param>
    [Theory]
    [InlineData("Id", "bad", "Invalid catalog record: bad")]
    [InlineData("Id", "R002", "Invalid catalog record: R002")]
    [InlineData("Label", " ", "Invalid catalog record: R001")]
    [InlineData("Kind", "Unknown", "Invalid catalog record: R001")]
    [InlineData("Scope", "Unknown", "Invalid catalog record: R001")]
    [InlineData("Tier", "Unknown", "Invalid catalog record: R001")]
    [InlineData("Value", "UNKNOWN", "Invalid registry value kind.")]
    [InlineData("Kind", "Security", "Catalog population mismatch.")]
    public void InvalidCatalogFixtureIsRejected(string property, string value, string message)
    {
        ArgumentNullException.ThrowIfNull(property);
        ArgumentNullException.ThrowIfNull(value);
        ArgumentNullException.ThrowIfNull(message);
        var json = System.Text.Json.JsonSerializer.Serialize(Catalog.LoadEmbedded());
        var array = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsArray();
        array[0]!.AsObject()[property] = value;
        var exception = Assert.Throws<InvalidDataException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(array.ToJsonString())));
        Assert.Equal(message, exception.Message);
    }

    /// <summary>Rejects a null required catalog label in an isolated data fixture.</summary>
    [Fact]
    public void NullRequiredCatalogLabelIsRejected()
    {
        var json = System.Text.Json.JsonSerializer.Serialize(Catalog.LoadEmbedded());
        var array = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsArray();
        array[0]!.AsObject()["Label"] = null;
        Assert.Throws<System.Text.Json.JsonException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(array.ToJsonString())));
    }

    /// <summary>Checks the boundary for a recorded minimum build.</summary>
    [Fact]
    public void ZeroMinimumBuildIsRejected()
    {
        var json = System.Text.Json.JsonSerializer.Serialize(Catalog.LoadEmbedded());
        var array = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsArray();
        array[0]!.AsObject()["MinBuild"] = 0;
        var exception = Assert.Throws<InvalidDataException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(array.ToJsonString())));
        Assert.Equal("Invalid catalog record: R001", exception.Message);
    }

    /// <summary>Checks that a complete marker without a JSON value is not a catalog.</summary>
    [Fact]
    public void MarkerWithoutCatalogIsRejected()
    {
        Assert.ThrowsAny<System.Text.Json.JsonException>(() => Catalog.Parse(Encoding.UTF8.GetPreamble()));
    }
}
