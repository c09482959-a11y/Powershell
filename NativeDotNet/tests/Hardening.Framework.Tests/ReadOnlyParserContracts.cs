// <copyright file="ReadOnlyParserContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;
using Xunit.Abstractions;

/// <summary>Checks read-only parser and observation distinctions using synthetic inputs.</summary>
public sealed class ReadOnlyParserContracts
{
    private readonly ITestOutputHelper testOutput;

    /// <summary>Initializes a new instance of the <see cref="ReadOnlyParserContracts"/> class.</summary>
    /// <param name="output">The xUnit per-test diagnostic sink.</param>
    public ReadOnlyParserContracts(ITestOutputHelper output) => this.testOutput = output;

    /// <summary>Checks that an empty assignment is distinct from an absent assignment.</summary>
    [Fact]
    public void SecurityInfDistinguishesAbsentAndEmpty()
    {
        var inf = SecurityInf.Parse("[Privilege Rights]\nSeDenyInteractiveLogonRight=");
        var empty = inf.Observe("Privilege Rights", "SeDenyInteractiveLogonRight");
        var absent = inf.Observe("Privilege Rights", "SeInteractiveLogonRight");
        Assert.True(empty.Known);
        Assert.Empty(empty.Display);
        Assert.NotEqual(empty.Display, absent.Display, StringComparer.Ordinal);
    }

    /// <summary>Checks rejection of duplicate case-insensitive INF properties.</summary>
    [Fact]
    public void DuplicateInfPropertyIsRejected()
    {
        Assert.Throws<InvalidDataException>(() => SecurityInf.Parse("[A]\nX=1\nx=2"));
    }

    /// <summary>Rejects security INF text containing embedded non-tab control characters.</summary>
    /// <param name="text">The invalid INF fixture.</param>
    /// <param name="scenario">An ASCII label that distinguishes otherwise ambiguous Unicode test identities.</param>
    [Theory]
    [InlineData("[System Access]\0\nMaximumPasswordAge=365", "nul-in-section")]
    [InlineData("[System Access]\nMaximumPasswordAge=365\0", "nul-at-end")]
    [InlineData("[System Access]\nMaximumPassword\0Age=365", "nul-in-name")]
    [InlineData("[System Access]\u0001\nMaximumPasswordAge=365", "soh-section")]
    [InlineData("[System Access]\nMaximumPassword\u0002Age=365", "stx-name")]
    [InlineData("[System Access]\nMaximumPasswordAge=365\u001F", "unit-separator-end")]
    [InlineData("[System Access]\u202E\nMaximumPasswordAge=365", "bidi-override-section")]
    [InlineData("[System Access]\nMaximumPassword\u2066Age=365", "bidi-isolate-name")]
    [InlineData("[System Access]\nMaximumPasswordAge=365\u200F", "rtl-mark-at-end")]
    [InlineData("[System Access]\nMaximumPassword\u2028Age=365", "line-separator")]
    [InlineData("[System Access]\nMaximumPasswordAge=365\u2029", "paragraph-separator")]
    [InlineData("[System Access]\n\uFEFFMaximumPasswordAge=365", "midstream-bom")]
    public void SecurityInfRejectsEmbeddedControls(string text, string scenario)
    {
        this.testOutput.WriteLine(scenario);
        Assert.Throws<InvalidDataException>(() => SecurityInf.Parse(text));
    }

    /// <summary>Unpaired UTF-16 must be rejected before a security INF assignment can become known.</summary>
    /// <param name="highSurrogate">Selects the unpaired high or low surrogate.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SecurityInfRejectsMalformedUtf16InContent(bool highSurrogate)
    {
        string invalid = highSurrogate ? "\uD800" : "\uDC00";
        Assert.Throws<InvalidDataException>(
            () => SecurityInf.Parse("[System Access]\nMaximumPasswordAge=365" + invalid));
    }

    /// <summary>Malformed UTF-16 lookup identities cannot become known absence evidence.</summary>
    /// <param name="highSurrogate">Selects the unpaired high or low surrogate.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SecurityInfRejectsMalformedUtf16Lookup(bool highSurrogate)
    {
        string invalid = highSurrogate ? "\uD800" : "\uDC00";
        var inf = SecurityInf.Parse("[System Access]\nMaximumPasswordAge=365");
        Assert.False(inf.Observe("System Access", "Maximum" + invalid + "PasswordAge").Known);
    }

    /// <summary>Registry.pol observations cannot treat malformed lookup identity as known absence.</summary>
    /// <param name="highSurrogate">Selects the unpaired high or low surrogate.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RegistryPolicyRejectsMalformedUtf16Lookup(bool highSurrogate)
    {
        string invalid = highSurrogate ? "\uD800" : "\uDC00";
        var policy = RegistryPolicy.Parse(RegistryFixture("K", "A"));
        Assert.False(policy.Observe("K" + invalid, "A").Known);
    }

    /// <summary>Valid supplementary Unicode identifiers remain readable rather than causing false unknown results.</summary>
    [Fact]
    public void ValidSupplementaryIdentifiersRemainKnown()
    {
        const string suffix = "\uD83D\uDE00";
        var inf = SecurityInf.Parse("[Section" + suffix + "]\nName" + suffix + "=365");
        Assert.Equal("365", inf.Observe("Section" + suffix, "Name" + suffix).Display);
        var registry = RegistryPolicy.Parse(RegistryFixture("K" + suffix, "A" + suffix));
        Assert.True(registry.Observe("K" + suffix, "A" + suffix).Known);
    }

    /// <summary>Keeps a single initial byte-order mark and field-separating tabs compatible with valid INF text.</summary>
    [Fact]
    public void SecurityInfPreservesInitialBomAndTabs()
    {
        var inf = SecurityInf.Parse("\uFEFF[System Access]\n\tMaximumPasswordAge\t=\t365");
        Assert.Equal("365", inf.Observe("System Access", "MaximumPasswordAge").Display);
    }

    /// <summary>Rejects invisible or control characters in Registry.pol key/value identities.</summary>
    /// <param name="key">The synthetic registry policy key.</param>
    /// <param name="name">The synthetic registry value name.</param>
    /// <param name="scenario">An ASCII label that distinguishes otherwise ambiguous Unicode test identities.</param>
    [Theory]
    [InlineData("K\u0001", "A", "soh-key")]
    [InlineData("K", "A\u001F", "unit-separator-value")]
    [InlineData("K\u202E", "A", "bidi-override-key")]
    [InlineData("K", "A\u2066", "bidi-isolate-value")]
    [InlineData("K\u2028", "A", "line-separator-key")]
    [InlineData("K", "A\u2029", "paragraph-separator-value")]
    public void RegistryPolicyRejectsInvisibleControlIdentities(string key, string name, string scenario)
    {
        this.testOutput.WriteLine(scenario);
        Assert.Throws<InvalidDataException>(() => RegistryPolicy.Parse(RegistryFixture(key, name)));
    }

    /// <summary>Invalid lookup identifiers cannot be mistaken for an absent configured policy record.</summary>
    /// <param name="key">The synthetic observation key.</param>
    /// <param name="name">The synthetic observation name.</param>
    /// <param name="scenario">An ASCII label that distinguishes otherwise ambiguous Unicode test identities.</param>
    [Theory]
    [InlineData("", "A", "empty-key")]
    [InlineData("K\u202E", "A", "bidi-override-key")]
    [InlineData("K", "A\u2066", "bidi-isolate-value")]
    [InlineData("K", "A\u0001", "soh-value")]
    [InlineData("K", null, "null-value")]
    public void MalformedRegistryLookupIsUnknown(string key, string? name, string scenario)
    {
        this.testOutput.WriteLine(scenario);
        byte[] bytes = RegistryFixture("K", "A");
        var observed = RegistryPolicy.Parse(bytes).Observe(key, name!);
        Assert.False(observed.Known);
    }

    /// <summary>Invalid security INF lookup identities must never be mistaken for a known absent policy.</summary>
    /// <param name="section">The invalid section identity.</param>
    /// <param name="name">The invalid setting identity.</param>
    /// <param name="scenario">An ASCII label that distinguishes otherwise ambiguous Unicode test identities.</param>
    [Theory]
    [InlineData(null, "MaximumPasswordAge", "null-section")]
    [InlineData("", "MaximumPasswordAge", "empty-section")]
    [InlineData(" ", "MaximumPasswordAge", "space-section")]
    [InlineData("System\u202E Access", "MaximumPasswordAge", "bidi-override-section")]
    [InlineData("System\u2028Access", "MaximumPasswordAge", "line-separator-section")]
    [InlineData("System Access", null, "null-name")]
    [InlineData("System Access", "", "empty-name")]
    [InlineData("System Access", "Maximum\u0000PasswordAge", "nul-in-name")]
    [InlineData("System Access", "Maximum\u2066PasswordAge", "bidi-isolate-name")]
    [InlineData("System Access", "Maximum\u2029PasswordAge", "paragraph-separator-name")]
    public void MalformedSecurityInfLookupIsUnknown(string? section, string? name, string scenario)
    {
        this.testOutput.WriteLine(scenario);
        var inf = SecurityInf.Parse("[System Access]\nMaximumPasswordAge=365");
        var observation = inf.Observe(section!, name!);
        Assert.False(observation.Known);
    }

    /// <summary>Audit CSV machine identities with unpaired UTF-16 must not qualify as source evidence.</summary>
    /// <param name="highSurrogate">Selects an unpaired high or low surrogate.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AuditCsvRejectsMalformedUtf16Machine(bool highSurrogate)
    {
        string invalid = highSurrogate ? "\uD800" : "\uDC00";
        Assert.Throws<InvalidDataException>(() => AuditReportReader.Parse(
            AuditFixture("HOST" + invalid, "Audit")));
    }

    /// <summary>Audit CSV subcategory identities with unpaired UTF-16 must not qualify as source evidence.</summary>
    /// <param name="highSurrogate">Selects an unpaired high or low surrogate.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AuditCsvRejectsMalformedUtf16Subcategory(bool highSurrogate)
    {
        string invalid = highSurrogate ? "\uD800" : "\uDC00";
        Assert.Throws<InvalidDataException>(() => AuditReportReader.Parse(
            AuditFixture("HOST", "Audit" + invalid)));
    }

    /// <summary>Valid supplementary characters in audit labels remain acceptable.</summary>
    [Fact]
    public void AuditCsvValidSupplementaryIdentityIsAccepted()
    {
        var report = AuditReportReader.Parse(AuditFixture("HOST\uD83D\uDE00", "Audit\uD83D\uDE00"));
        Assert.Single(report);
    }

    /// <summary>Rejects ambiguous machine or audit subcategory names in a GUID-keyed CSV report.</summary>
    /// <param name="machine">The synthetic source machine name.</param>
    /// <param name="subcategory">The synthetic audit subcategory label.</param>
    /// <param name="scenario">An ASCII label that distinguishes otherwise ambiguous Unicode test identities.</param>
    [Theory]
    [InlineData("HOST\u0000", "Audit", "nul-machine")]
    [InlineData("HOST\u202E", "Audit", "bidi-override-machine")]
    [InlineData("HOST\u2066", "Audit", "bidi-isolate-machine")]
    [InlineData("HOST\u2028", "Audit", "line-separator-machine")]
    [InlineData("HOST", "Audit\u001F", "unit-separator-subcategory")]
    [InlineData("HOST", "Audit\u200F", "rtl-mark-subcategory")]
    [InlineData("HOST", "Audit\u2029", "paragraph-separator-subcategory")]
    [InlineData("HOST", "", "empty-subcategory")]
    public void AuditReportRejectsMalformedSourceIdentities(string machine, string subcategory, string scenario)
    {
        this.testOutput.WriteLine(scenario);
        var guid = Catalog.LoadEmbedded().First(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal)).Key;
        var csv = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\n" +
            machine + ",System," + subcategory + "," + guid + ",Success,\r\n";
        Assert.Throws<InvalidDataException>(() => AuditReportReader.Parse(csv));
    }

    /// <summary>Checks that incomplete NetBIOS adapter data cannot be counted as a valid observation.</summary>
    [Fact]
    public void NetbiosAdapterDecoderRejectsMissingAndMalformedWmiValues()
    {
        var identifier = Guid.NewGuid();
        Assert.Null(LocalFeatureReader.DecodeAdapter(id: null, option: 2u));
        Assert.Null(LocalFeatureReader.DecodeAdapter(id: identifier.ToString(), option: null));
        Assert.Null(LocalFeatureReader.DecodeAdapter(id: identifier.ToString(), option: 3u));
        Assert.Null(LocalFeatureReader.DecodeAdapter(id: identifier.ToString(), option: "2"));
        Assert.Null(LocalFeatureReader.DecodeAdapter(id: Guid.Empty.ToString(), option: 2u));
        var accepted = LocalFeatureReader.DecodeAdapter(id: identifier.ToString(), option: 2u);
        Assert.NotNull(accepted);
        Assert.Equal(identifier, accepted.Id);
        Assert.Equal(2u, accepted.Option);
    }

    /// <summary>Checks that decoded audit flags preserve the expected known-value indicator.</summary>
    /// <param name="flags">The audit flag fixture.</param>
    /// <param name="known">The expected known-value indicator.</param>
    [Theory]
    [InlineData(0u, false)]
    [InlineData(1u, true)]
    [InlineData(2u, true)]
    [InlineData(3u, true)]
    [InlineData(4u, true)]
    [InlineData(5u, false)]
    public void AuditFlagsRetainUnknownDistinctFromConfiguredValues(uint flags, bool known)
    {
        Assert.Equal(known, AuditPolicyReader.Decode(flags).Known);
    }

    /// <summary>Rejects unrecognized scope values before registry access.</summary>
    /// <param name="scope">The invalid scope being tested.</param>
    [Theory]
    [InlineData("Other")]
    [InlineData("user")]
    [InlineData("")]
    public void RegistryReaderNeverDefaultsUnknownScopeToCurrentUser(string scope)
    {
        var row = Catalog.LoadEmbedded().First(r => string.Equals(r.Kind, "Registry", StringComparison.Ordinal)) with { Scope = scope };
        var actual = RegistryReader.Observe(row);
        Assert.False(actual.Known);
        Assert.Equal("Unknown - unsupported registry scope", actual.Display);
    }

    /// <summary>Rejects invalid local policy scopes rather than using the current user's policy.</summary>
    /// <param name="scope">The malformed scope being tested.</param>
    [Theory]
    [InlineData("Other")]
    [InlineData("user")]
    [InlineData("")]
    public void LocalPolicyReaderNeverDefaultsUnknownScopeToUser(string scope)
    {
        var row = Catalog.LoadEmbedded().First(r => string.Equals(r.Kind, "Registry", StringComparison.Ordinal)) with { Scope = scope };
        var actual = new LocalPolicyReader().Observe(row);
        Assert.False(actual.Known);
        Assert.Equal("Unknown - unsupported local policy scope", actual.Display);
    }

    /// <summary>Rejects security assignments that are not explicitly scoped to the computer.</summary>
    /// <param name="scope">The invalid scope being tested.</param>
    [Theory]
    [InlineData("User")]
    [InlineData("Other")]
    [InlineData("")]
    public void SecurityPoliciesRejectNonComputerScopes(string scope)
    {
        var row = Catalog.LoadEmbedded().First(r => string.Equals(r.Kind, "Security", StringComparison.Ordinal)) with { Scope = scope };
        var result = SecurityPolicyReader.Observe(row);
        Assert.False(result.Known);
        Assert.Equal("Unknown - unsupported security policy scope", result.Display);
    }

    /// <summary>Rejects audit observations unless the catalog explicitly requests machine policy.</summary>
    /// <param name="scope">The invalid scope being tested.</param>
    [Theory]
    [InlineData("User")]
    [InlineData("Other")]
    [InlineData("")]
    public void AuditPoliciesRejectNonComputerScopes(string scope)
    {
        var row = Catalog.LoadEmbedded().First(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal)) with { Scope = scope };
        var result = AuditPolicyReader.Observe(row);
        Assert.False(result.Known);
        Assert.Equal("Unknown - unsupported audit scope", result.Display);
    }

    private static string AuditFixture(string machine, string subcategory)
    {
        var id = Catalog.LoadEmbedded().First(row => string.Equals(row.Kind, "Audit", StringComparison.Ordinal)).Key;
        return "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\n" +
            machine + ",System," + subcategory + "," + id + ",Success,\r\n";
    }

    /// <summary>Encodes one synthetic DWORD registry policy record for parser contract testing.</summary>
    /// <param name="key">The policy key.</param>
    /// <param name="name">The policy value name.</param>
    /// <returns>The synthetic Registry.pol file.</returns>
    private static byte[] RegistryFixture(string key, string name)
    {
        using var output = new MemoryStream();
        output.Write("PReg"u8.ToArray());
        output.Write(BitConverter.GetBytes(1u));
        output.Write(System.Text.Encoding.Unicode.GetBytes("[" + key + "\0;" + name + "\0;"));
        output.Write(BitConverter.GetBytes(4u));
        output.Write(System.Text.Encoding.Unicode.GetBytes(";"));
        output.Write(BitConverter.GetBytes(4u));
        output.Write(System.Text.Encoding.Unicode.GetBytes(";"));
        output.Write(new byte[4]);
        output.Write(System.Text.Encoding.Unicode.GetBytes("]"));
        return output.ToArray();
    }
}
