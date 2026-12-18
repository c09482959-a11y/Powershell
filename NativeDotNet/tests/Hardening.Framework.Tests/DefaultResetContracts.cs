// <copyright file="DefaultResetContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Contracts for safe REV008 reset evidence without native policy writes.</summary>
public sealed class DefaultResetContracts
{
    /// <summary>All 342 original controls are present; no unsupported default is fabricated.</summary>
    [Fact]
    public void EveryOriginalControlIsPendingWithoutInventedDefaults()
    {
        var catalog = Catalog.LoadEmbedded();
        var dispositions = DefaultResetMapping.ForCatalog(catalog);
        Assert.Equal(342, dispositions.Count);
        for (int i = 0; i < catalog.Count; i++)
        {
            Assert.Same(catalog[i], dispositions[i].Control);
            Assert.False(dispositions[i].CanReset);
            Assert.Equal("No independently documented and Windows-verified policy-specific reset mapping has been admitted.", dispositions[i].Reason);
            Assert.Null(dispositions[i].VerifiedDefaultPolicyState);
            Assert.Null(dispositions[i].VerifiedDefaultEffectiveState);
        }
    }

    /// <summary>An altered original row cannot acquire a Windows-default reset authorization.</summary>
    [Fact]
    public void ModifiedRecordIsUnadmittedAndCannotReset()
    {
        var original = Catalog.LoadEmbedded()[0];
        var forged = original with { Value = "FORGED" };
        var disposition = DefaultResetMapping.Inspect(forged);
        Assert.False(disposition.CanReset);
        Assert.StartsWith("Unadmitted", disposition.Status, StringComparison.Ordinal);
        Assert.Equal("The supplied control is not an exact canonical catalog record.", disposition.Reason);
    }

    /// <summary>Only explicitly managed policy identities may appear in reset scope.</summary>
    [Fact]
    public void ManagedScopeNeverExpandsToUntouchedPolicies()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[1].Id };
        var result = DefaultResetMapping.ForManaged(catalog, managed);
        var item = Assert.Single(result);
        Assert.Same(catalog[1], item.Control);
        Assert.False(item.CanReset);
    }

    /// <summary>Unknown or forged managed identity cannot be silently reset.</summary>
    [Fact]
    public void UnknownManagedIdentityFailsClosed()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { "X999" };
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, managed));
    }

    /// <summary>An altered catalog cannot be used to construct a reset scope.</summary>
    [Fact]
    public void NoncanonicalCatalogFailsClosed()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[0] = catalog[0] with { Value = "FORGED" };
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForCatalog(catalog));
    }
}
