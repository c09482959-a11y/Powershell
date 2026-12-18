// <copyright file="AuditEvidenceAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Windows;
using Xunit;

/// <summary>Checks that audit reconciliation cannot trust forged catalog or source identities.</summary>
public sealed class AuditEvidenceAdmissionContracts
{
    private static readonly IReadOnlyList<CatalogEntry> Admitted = Catalog.LoadEmbedded();

    /// <summary>Authentic audit records reconcile without upgrading unverified conflicting sources.</summary>
    [Fact]
    public void AdmittedCatalogStillReconcilesValidReadOnlyEvidence()
    {
        var audit = Admitted.Where(row => string.Equals(row.Kind, "Audit", StringComparison.Ordinal)).ToArray();
        var observations = Native(audit);
        var report = Report(audit);
        var result = AuditReportReader.Reconcile(Admitted, observations, report);
        Assert.Equal(audit.Length, result.Count);
        Assert.All(result.Values, entry => Assert.True(entry.Known));
    }

    /// <summary>Changes to any original audit catalog identity or population must be rejected.</summary>
    /// <param name="variation">The adversarial catalog change.</param>
    [Theory]
    [InlineData("id")]
    [InlineData("kind")]
    [InlineData("value")]
    [InlineData("scope")]
    [InlineData("missing")]
    [InlineData("reversed")]
    [InlineData("duplicated")]
    public void UnadmittedCatalogCannotPromoteAuditEvidence(string variation)
    {
        var rows = Admitted.ToArray();
        var index = Array.FindIndex(rows, row => string.Equals(row.Kind, "Audit", StringComparison.Ordinal));
        var firstAdmittedRow = rows[0];
        rows = variation switch
        {
            "id" => Replace(rows, index, row => row with { Id = "X999" }),
            "kind" => Replace(rows, index, row => row with { Kind = "Registry" }),
            "value" => Replace(rows, index, row => row with { Value = "FORGED" }),
            "scope" => Replace(rows, index, row => row with { Scope = "User" }),
            "missing" => rows[..^1],
            "reversed" => rows.Reverse().ToArray(),
            "duplicated" => Replace(rows, index, _ => firstAdmittedRow),
            _ => throw new InvalidOperationException("Unsupported catalog mutation."),
        };
        var native = Native(Admitted.Where(row => string.Equals(row.Kind, "Audit", StringComparison.Ordinal)).ToArray());
        var report = Report(Admitted.Where(row => string.Equals(row.Kind, "Audit", StringComparison.Ordinal)).ToArray());
        Assert.Throws<InvalidDataException>(() => AuditReportReader.Reconcile(rows, native, report));
    }

    /// <summary>Reconciliation cannot ignore an extraneous purported native policy identity.</summary>
    [Fact]
    public void ExtraNativeAuditIdentityFailsClosed()
    {
        var audit = Admitted.Where(row => string.Equals(row.Kind, "Audit", StringComparison.Ordinal)).ToArray();
        var native = Native(audit);
        native.Add("X999", new("1", Known: true));
        Assert.Throws<InvalidDataException>(() => AuditReportReader.Reconcile(Admitted, native, Report(audit)));
    }

    /// <summary>Reconciliation cannot promote an incomplete native audit census.</summary>
    [Fact]
    public void MissingNativeAuditIdentityFailsClosed()
    {
        var audit = Admitted.Where(row => string.Equals(row.Kind, "Audit", StringComparison.Ordinal)).ToArray();
        var native = Native(audit);
        native.Remove(audit[^1].Id);
        Assert.Throws<InvalidDataException>(() => AuditReportReader.Reconcile(Admitted, native, Report(audit)));
    }

    private static CatalogEntry[] Replace(CatalogEntry[] entries, int index, Func<CatalogEntry, CatalogEntry> change)
    {
        entries[index] = change(entries[index]);
        return entries;
    }

    private static Dictionary<string, PolicyObservation> Native(CatalogEntry[] audit)
    {
        return audit.ToDictionary(
            row => row.Id,
            row => new PolicyObservation(
                string.Equals(row.Id, audit[0].Id, StringComparison.Ordinal) ? "1" : AuditReportReader.ZeroFlagMessage,
                Known: string.Equals(row.Id, audit[0].Id, StringComparison.Ordinal)),
            StringComparer.Ordinal);
    }

    private static Dictionary<Guid, string> Report(CatalogEntry[] audit)
    {
        return audit.ToDictionary(row => Guid.Parse(row.Key), row => string.Equals(row.Id, audit[0].Id, StringComparison.Ordinal) ? "1" : "0");
    }
}
