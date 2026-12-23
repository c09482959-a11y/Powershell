// <copyright file="NullCatalogAndRecoveryCollectionsContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Ensures missing native catalog and captured-step objects cannot become trusted evidence.</summary>
public sealed class NullCatalogAndRecoveryCollectionsContracts
{
    /// <summary>Selection cannot classify a null control as a real catalog identity.</summary>
    [Fact]
    public void NullSelectionCatalogEntryIsRejected()
    {
        var failure = Assert.Throws<InvalidDataException>(() => SelectionReconciliation.Build(
            [null!],
            new HashSet<string>(StringComparer.Ordinal),
            null,
            false,
            22621));
        Assert.Equal("Missing catalog control identity.", failure.Message);
    }

    /// <summary>Legacy state XML cannot be inspected against an invalid catalog.</summary>
    [Fact]
    public void NullLegacyReferenceCatalogEntryIsRejectedBeforeXmlRead()
    {
        using var input = new MemoryStream();
        var failure = Assert.Throws<InvalidDataException>(() => LegacyStateInspection.Inspect(input, [null!]));
        Assert.Equal("Invalid reference catalog identities.", failure.Message);
    }

    /// <summary>A missing captured journal step cannot be recorded as original state.</summary>
    [Fact]
    public void NullCapturedJournalStepIsRejected()
    {
        var catalog = Catalog.LoadEmbedded();
        var failure = Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, [null!], catalog));
        Assert.Equal("Invalid capture population.", failure.Message);
    }

    /// <summary>The full independently admitted catalog cannot contain a null object.</summary>
    [Fact]
    public void NullRecoveryReferenceCatalogEntryIsRejected()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[0] = null!;
        var failure = Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, Array.Empty<CapturedStep>(), catalog));
        Assert.Equal("Recovery capture catalog does not match the admitted embedded resource.", failure.Message);
    }
}
