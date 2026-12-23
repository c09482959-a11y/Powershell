// <copyright file="ReadOnlyMicrosoftBaselineRegistryObservationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Xunit;

/// <summary>No unapproved source can become effective compliance or a generic registry read.</summary>
public sealed class ReadOnlyMicrosoftBaselineRegistryObservationContracts
{
    private static CatalogEntry Canonical => Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal));

    /// <summary>Verifies exact canonical computer value can be compared but cannot become compliance.</summary>
    [Fact]
    public void ExactCanonicalComputerValueCanBeComparedButCannotBecomeCompliance()
    {
        MicrosoftBaselineRuleLedger source = Ledger(RegistrySource());
        var result = ReadOnlyMicrosoftBaselineRegistryObserver.AssessOffline(
            source,
            new Dictionary<string, RegistryObservation>(StringComparer.Ordinal)
            {
                ["R001"] = new("DWORD:1", Known: true),
            },
            26100);
        var row = Assert.Single(result.Rows);
        Assert.True(row.ReadAttempted);
        Assert.Equal("ObservedMatchesUnapprovedSourceCandidate", row.Status);
        Assert.Equal(1, result.MatchingUnapprovedSourceValues);
        Assert.Equal("OfflineProvidedEvidenceNotHostMeasurement", result.ObservationOrigin);
        Assert.False(result.MayApply);
        Assert.False(result.EffectiveHostComplianceMeasured);
        Assert.False(result.BaselinePublisherIndependentlyVerified);
        Assert.Equal(64, row.ObservedValueSha256?.Length);
        Assert.DoesNotContain("DWORD:1", row.ObservedValueSha256 ?? string.Empty, StringComparison.Ordinal);
    }

    /// <summary>Verifies distinct observation outcomes cannot be called matches.</summary>
    /// <param name="value">The value input provided to DistinctObservationOutcomesCannotBeCalledMatches for isolated contract validation.</param>
    /// <param name="known">The known input provided to DistinctObservationOutcomesCannotBeCalledMatches for isolated contract validation.</param>
    /// <param name="expected">The expected input provided to DistinctObservationOutcomesCannotBeCalledMatches for isolated contract validation.</param>
    [Theory]
    [InlineData("DWORD:0", true, "ObservedDiffersFromUnapprovedSourceCandidate")]
    [InlineData("Not present", true, "ObservedNotPresent")]
    [InlineData("Access denied", false, "ObservedUnknown")]
    public void DistinctObservationOutcomesCannotBeCalledMatches(
        string value, bool known, string expected)
    {
        var result = ReadOnlyMicrosoftBaselineRegistryObserver.AssessOffline(
            Ledger(RegistrySource()),
            new Dictionary<string, RegistryObservation>(StringComparer.Ordinal) { ["R001"] = new(value, known) },
            26100);
        Assert.Equal(expected, Assert.Single(result.Rows).Status);
        Assert.Equal(0, result.MatchingUnapprovedSourceValues);
        Assert.False(result.EffectiveHostComplianceMeasured);
    }

    /// <summary>Verifies cross scope user policy cannot drive computer registry observation.</summary>
    [Fact]
    public void CrossScopeUserPolicyCannotDriveComputerRegistryObservation()
    {
        CatalogEntry control = Canonical;
        string name = Gpo("A") + "/DomainSysvol/GPO/User/registry.pol";
        var result = ReadOnlyMicrosoftBaselineRegistryObserver.AssessOffline(
            Ledger((name, Pol(control.Key, control.Name, 1))),
            new Dictionary<string, RegistryObservation>(StringComparer.Ordinal) { ["R001"] = new("DWORD:1", true) },
            26100);
        Assert.False(Assert.Single(result.Rows).ReadAttempted);
        Assert.Equal(0, result.MatchingUnapprovedSourceValues);
    }

    /// <summary>Verifies duplicate gpo source owners cannot drive any registry observation.</summary>
    [Fact]
    public void DuplicateGpoSourceOwnersCannotDriveAnyRegistryObservation()
    {
        var input = RegistrySource();
        var other = (Gpo("B") + "/DomainSysvol/GPO/Machine/registry.pol", input.Data);
        var result = ReadOnlyMicrosoftBaselineRegistryObserver.AssessOffline(
            Ledger(input, other),
            new Dictionary<string, RegistryObservation>(StringComparer.Ordinal) { ["R001"] = new("DWORD:1", true) },
            26100);
        Assert.Equal(2, result.Rows.Count);
        Assert.All(result.Rows, row =>
        {
            Assert.Equal("AmbiguousMultipleGpoOriginsNotObserved", row.Status);
            Assert.False(row.ReadAttempted);
        });
    }

    /// <summary>Verifies unmapped source cannot read any original catalog setting.</summary>
    [Fact]
    public void UnmappedSourceCannotReadAnyOriginalCatalogSetting()
    {
        var input = (Gpo("A") + "/DomainSysvol/GPO/Machine/registry.pol",
            Pol(@"SOFTWARE\UnknownCompany\UnknownPolicy", "Mystery", 1));
        var result = ReadOnlyMicrosoftBaselineRegistryObserver.AssessOffline(
            Ledger(input),
            new Dictionary<string, RegistryObservation>(StringComparer.Ordinal) { ["R001"] = new("DWORD:1", true) },
            26100);
        Assert.Equal("UnmappedOrUnqualifiedSourceNotObserved", Assert.Single(result.Rows).Status);
    }

    /// <summary>Verifies falsified catalog id cannot redirect read to a second control.</summary>
    [Fact]
    public void FalsifiedCatalogIdCannotRedirectReadToASecondControl()
    {
        MicrosoftBaselineRuleLedger source = Ledger(RegistrySource());
        MicrosoftBaselineSourceRule row = Assert.Single(source.Rules);
        MicrosoftBaselineRuleLedger corrupted = source with
        {
            Rules = [row with { TentativeCatalogId = "R002" }],
        };
        var result = ReadOnlyMicrosoftBaselineRegistryObserver.AssessOffline(
            corrupted, new Dictionary<string, RegistryObservation>(StringComparer.Ordinal) { ["R002"] = new("DWORD:1", true) }, 26100);
        Assert.Equal("UnadmittedCatalogBindingNotObserved", Assert.Single(result.Rows).Status);
        Assert.False(Assert.Single(result.Rows).ReadAttempted);
    }

    /// <summary>Verifies inapplicable build cannot create observation.</summary>
    [Fact]
    public void InapplicableBuildCannotCreateObservation()
    {
        MicrosoftBaselineRuleLedger source = Ledger(RegistrySource());
        var result = ReadOnlyMicrosoftBaselineRegistryObserver.AssessOffline(
            source, new Dictionary<string, RegistryObservation>(StringComparer.Ordinal) { ["R001"] = new("DWORD:1", true) }, 0);
        Assert.Equal("CatalogMinimumBuildNotMet", Assert.Single(result.Rows).Status);
        Assert.False(Assert.Single(result.Rows).ReadAttempted);
    }

    /// <summary>Verifies expected source hash mismatch is rejected before observation.</summary>
    [Fact]
    public void ExpectedSourceHashMismatchIsRejectedBeforeObservation()
    {
        byte[] payload = Build(RegistrySource());
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyMicrosoftBaselineRuleLedger.Inspect(payload, new string('0', 64)));
    }

    private static (string Name, byte[] Data) RegistrySource()
    {
        CatalogEntry row = Canonical;
        return (Gpo("A") + "/DomainSysvol/GPO/Machine/registry.pol",
            Pol(row.Key, row.Name, row.RegistryDword));
    }

    private static MicrosoftBaselineRuleLedger Ledger(params (string Name, byte[] Data)[] files)
    {
        byte[] bytes = Build(files);
        return ReadOnlyMicrosoftBaselineRuleLedger.Inspect(
            bytes,
            Convert.ToHexStringLower(SHA256.HashData(bytes)));
    }

    private static string Gpo(string name) => "Microsoft Test/GPOs/" +
        (string.Equals(name, "A", StringComparison.Ordinal) ? "{11111111-1111-1111-1111-111111111111}" : "{22222222-2222-2222-2222-222222222222}");

    private static byte[] Build(params (string Name, byte[] Data)[] files)
    {
        using var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach ((string name, byte[] bytes) in files)
            {
                using Stream target = zip.CreateEntry(name, CompressionLevel.Fastest).Open();
                target.Write(bytes);
            }
        }

        return stream.ToArray();
    }

    private static byte[] Pol(string key, string name, uint value)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.Unicode, leaveOpen: true);
        writer.Write(new byte[] { 0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0 });
        writer.Write((ushort)'[');
        writer.Write(Encoding.Unicode.GetBytes(key));
        writer.Write((ushort)0);
        writer.Write((ushort)';');
        writer.Write(Encoding.Unicode.GetBytes(name));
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
