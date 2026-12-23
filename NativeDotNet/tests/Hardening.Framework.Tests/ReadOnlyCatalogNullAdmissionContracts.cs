// <copyright file="ReadOnlyCatalogNullAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Untrusted null-catalog inputs never produce read-only security assertions.</summary>
public sealed class ReadOnlyCatalogNullAdmissionContracts
{
    /// <summary>All five public reporting entry points reject a missing catalog before processing evidence.</summary>
    [Fact]
    public void NullCanonicalCatalogIsRejectedByEveryPublicReadOnlyEntryPoint()
    {
        Assert.Throws<ArgumentNullException>(() => ReadOnlyCatalogEvidence.ReadBaselines(null!, 0));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyCatalogEvidence.ReadCompliance(null!));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyApplicationSettingsEvidence.Read(null!, "Custom"));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyCatalogInterchange.Export(null!));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyCatalogInterchange.Inspect("{"u8.ToArray(), null!));
    }

    /// <summary>Failing preconditions never grant profile or Windows policy authority.</summary>
    [Fact]
    public void NullCatalogCannotOverrideAnOtherwiseWellFormedEvidencePackage()
    {
        var canonical = Catalog.LoadEmbedded();
        byte[] evidence = ReadOnlyCatalogInterchange.Export(canonical);
        Assert.Throws<ArgumentNullException>(() => ReadOnlyCatalogInterchange.Inspect(evidence, null!));
        Assert.Equal(evidence, ReadOnlyCatalogInterchange.Export(canonical));
    }
}
