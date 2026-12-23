// <copyright file="ReadOnlyMicrosoftBaselineRuleLedgerContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Xunit;

/// <summary>Security-critical typed-source comparison is independent of publisher authorization.</summary>
public sealed class ReadOnlyMicrosoftBaselineRuleLedgerContracts
{
    /// <summary>Verifies registry dword source rule retains typed value gpo identity and tentative disposition.</summary>
    [Fact]
    public void RegistryDwordSourceRuleRetainsTypedValueGpoIdentityAndTentativeDisposition()
    {
        MicrosoftBaselineRuleLedger ledger = Parse(Build([Rule("A", 1)]));
        var row = Assert.Single(ledger.Rules);
        Assert.Equal("Registry.pol", row.Format);
        Assert.Equal("Computer", row.Scope);
        Assert.StartsWith("4:DWORD:1", row.Value, StringComparison.Ordinal);
        Assert.Equal("ParsedUnapproved", Assert.Single(ledger.Files).Disposition);
        Assert.Equal(1, Assert.Single(ledger.Files).ParsedRecords);
        Assert.False(ledger.MayApply);
        Assert.False(ledger.SourceIndependentlyVerified);
        Assert.False(ledger.EffectiveHostComplianceMeasured);
    }

    /// <summary>Verifies changed typed value is not equivalent even with identical source identity.</summary>
    [Fact]
    public void ChangedTypedValueIsNotEquivalentEvenWithIdenticalSourceIdentity()
    {
        MicrosoftBaselineRuleDelta comparison =
            ReadOnlyMicrosoftBaselineRuleDelta.Compare(
                Parse(Build([Rule("A", 1)])), Parse(Build([Rule("A", 0)])));
        Assert.Equal("ChangedValue", Assert.Single(comparison.Rows).Disposition);
        Assert.False(comparison.MayApply);
        Assert.False(comparison.SourceIndependentlyVerified);
        Assert.False(comparison.EffectiveHostComplianceMeasured);
    }

    /// <summary>Verifies same value across independent gpo source archives remains non authorizing.</summary>
    [Fact]
    public void SameValueAcrossIndependentGpoSourceArchivesRemainsNonAuthorizing()
    {
        var comparison = ReadOnlyMicrosoftBaselineRuleDelta.Compare(
            Parse(Build([Rule("A", 1)])), Parse(Build([Rule("B", 1)])));
        Assert.Equal("SameTypedValue", Assert.Single(comparison.Rows).Disposition);
        Assert.False(comparison.MayApply);
    }

    /// <summary>Verifies multiple gpo owners are ambiguous not silently deduplicated.</summary>
    [Fact]
    public void MultipleGpoOwnersAreAmbiguousNotSilentlyDeduplicated()
    {
        var prior = Parse(Build([Rule("A", 1), Rule("B", 1)]));
        var next = Parse(Build([Rule("A", 0)]));
        var result = ReadOnlyMicrosoftBaselineRuleDelta.Compare(prior, next);
        MicrosoftBaselineRuleDeltaRow row = Assert.Single(result.Rows);
        Assert.Equal("AmbiguousSourceIdentity", row.Disposition);
        Assert.Equal(2, row.PreviousSourceCount);
        Assert.Equal(1, row.CurrentSourceCount);
        Assert.Null(row.PreviousValue);
    }

    /// <summary>Verifies new and removed original policy identities stay explicit.</summary>
    [Fact]
    public void NewAndRemovedOriginalPolicyIdentitiesStayExplicit()
    {
        string left = Gpo("A") + "/DomainSysvol/GPO/Machine/registry.pol";
        string right = Gpo("B") + "/DomainSysvol/GPO/User/registry.pol";
        var previous = Parse(Build([(left, Pol(1))]));
        var next = Parse(Build([(right, Pol(1))]));
        var statuses = ReadOnlyMicrosoftBaselineRuleDelta.Compare(previous, next)
            .Rows.Select(x => x.Disposition).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        Assert.Equal(["AddedInNext", "RemovedInNext"], statuses);
    }

    /// <summary>Verifies unsupported file format cannot be misrepresented as complete typed census.</summary>
    [Fact]
    public void UnsupportedFileFormatCannotBeMisrepresentedAsCompleteTypedCensus()
    {
        string name = Gpo("A") + "/DomainSysvol/GPO/Machine/registry.pol";
        var source = Build([(name, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 })]);
        Assert.Throws<InvalidDataException>(() => Parse(source));
    }

    /// <summary>Verifies repeated inf unicode and version headers remain metadata not security policy conflicts.</summary>
    [Fact]
    public void RepeatedInfUnicodeAndVersionHeadersRemainMetadataNotSecurityPolicyConflicts()
    {
        string inf = "[Unicode]\r\nUnicode=yes\r\n" +
            "[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n";
        byte[] bytes = Encoding.Unicode.GetPreamble()
            .Concat(Encoding.Unicode.GetBytes(inf)).ToArray();
        string a = Gpo("A") +
            "/DomainSysvol/GPO/Machine/microsoft/windows nt/SecEdit/GptTmpl.inf";
        string b = Gpo("B") +
            "/DomainSysvol/GPO/Machine/microsoft/windows nt/SecEdit/GptTmpl.inf";
        MicrosoftBaselineRuleLedger ledger = Parse(Build([(a, bytes), (b, bytes)]));
        Assert.Equal(6, ledger.SourceMetadataRecords);
        Assert.Equal(0, ledger.PolicyCandidateRecords);
        MicrosoftBaselineRuleDelta delta = ReadOnlyMicrosoftBaselineRuleDelta.Compare(ledger, ledger);
        Assert.Equal(3, delta.Rows.Count);
        Assert.All(delta.Rows, row =>
        {
            Assert.Equal("NonPolicySourceMetadata", row.Disposition);
            Assert.True(row.MetadataOnly);
            Assert.Equal(2, row.PreviousSourceCount);
            Assert.Equal(2, row.CurrentSourceCount);
        });
        Assert.False(delta.MayApply);
    }

    /// <summary>Verifies wrong expected source hash rejects typed rule census.</summary>
    [Fact]
    public void WrongExpectedSourceHashRejectsTypedRuleCensus()
    {
        byte[] source = Build([Rule("A", 1)]);
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyMicrosoftBaselineRuleLedger.Inspect(source, new string('0', 64)));
    }

    /// <summary>Verifies duplicate zip member path case cannot be hidden by typed layer.</summary>
    [Fact]
    public void DuplicateZipMemberPathCaseCannotBeHiddenByTypedLayer()
    {
        var (name, payload) = Rule("A", 1);
        byte[] bytes = Build([(name, payload), (name.ToUpperInvariant(), payload)]);
        Assert.Throws<InvalidDataException>(() => Parse(bytes));
    }

    private static MicrosoftBaselineRuleLedger Parse(byte[] source) =>
        ReadOnlyMicrosoftBaselineRuleLedger.Inspect(
            source, Convert.ToHexStringLower(SHA256.HashData(source)));

    private static (string Name, byte[] Data) Rule(string gpo, uint value) =>
        (Gpo(gpo) + "/DomainSysvol/GPO/Machine/registry.pol", Pol(value));

    private static string Gpo(string name) => "Microsoft Test/GPOs/" +
        (string.Equals(name, "A", StringComparison.Ordinal) ? "{11111111-1111-1111-1111-111111111111}" : "{22222222-2222-2222-2222-222222222222}");

    private static byte[] Build((string Name, byte[] Data)[] members)
    {
        using var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach ((string name, byte[] bytes) in members)
            {
                using Stream target = zip.CreateEntry(name, CompressionLevel.Fastest).Open();
                target.Write(bytes);
            }
        }

        return stream.ToArray();
    }

    private static byte[] Pol(uint value)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.Unicode, leaveOpen: true);
        writer.Write(new byte[] { 0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0 });
        writer.Write((ushort)'[');
        writer.Write(Encoding.Unicode.GetBytes(@"SOFTWARE\Vendor\Policy"));
        writer.Write((ushort)0);
        writer.Write((ushort)';');
        writer.Write(Encoding.Unicode.GetBytes("Setting"));
        writer.Write((ushort)0);
        writer.Write((ushort)';');
        writer.Write(4U);
        writer.Write((ushort)';');
        writer.Write(4U);
        writer.Write((ushort)';');
        writer.Write(value);
        writer.Write((ushort)']');
        return stream.ToArray();
    }
}
