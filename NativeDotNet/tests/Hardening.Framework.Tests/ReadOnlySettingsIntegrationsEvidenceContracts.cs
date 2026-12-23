// <copyright file="ReadOnlySettingsIntegrationsEvidenceContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Adversarial native integration credential, source identity and host runtime contracts.</summary>
public sealed class ReadOnlySettingsIntegrationsEvidenceContracts
{
    /// <summary>Original rules remain source-verified but not approved.</summary>
    [Fact]
    public void OriginalCatalogDoesNotAuthorizeIntegration()
    {
        var result = ReadOnlySettingsIntegrationsEvidence.Read(Catalog.LoadEmbedded(), true, true, 10);
        Assert.Equal(8, result.Count);
        Assert.Contains("Original security controls=342", result[1], StringComparison.Ordinal);
        Assert.Contains("individually admitted=0", result[1], StringComparison.Ordinal);
        Assert.Contains("pending or prohibited=342", result[1], StringComparison.Ordinal);
    }

    /// <summary>True local .NET 10 prerequisites must not become integration approval.</summary>
    [Fact]
    public void LocalRuntimeAvailabilityIsNotAuthorization()
    {
        var result = ReadOnlySettingsIntegrationsEvidence.Read(Catalog.LoadEmbedded(), true, true, 10);
        Assert.Contains("Native process prerequisites: Present (local process only)", result[3], StringComparison.Ordinal);
        Assert.Contains("does not authorize installation", result[3], StringComparison.Ordinal);
    }

    /// <summary>Claims of external GitHub and connector authentication must never be fabricated.</summary>
    [Fact]
    public void ExternalConnectorsRemainUnconfigured()
    {
        var result = ReadOnlySettingsIntegrationsEvidence.Read(Catalog.LoadEmbedded(), true, true, 10);
        Assert.Contains("External integrations: Not configured", result[4], StringComparison.Ordinal);
        Assert.Contains("owner-scoped authentication", result[4], StringComparison.Ordinal);
    }

    /// <summary>Local inspection never reads or persists tokens or sessions.</summary>
    [Fact]
    public void SecretsAndBrowserSessionsRemainUntouched()
    {
        var result = ReadOnlySettingsIntegrationsEvidence.Read(Catalog.LoadEmbedded(), true, true, 10);
        Assert.Contains("Credentials, tokens, browser sessions", result[5], StringComparison.Ordinal);
        Assert.Contains("Not read, imported, exported or stored", result[5], StringComparison.Ordinal);
    }

    /// <summary>Connectivity cannot be authorized implicitly by navigating Settings.</summary>
    [Fact]
    public void AllRemoteTransfersAndActivationRemainDisabled()
    {
        var result = ReadOnlySettingsIntegrationsEvidence.Read(Catalog.LoadEmbedded(), true, true, 10);
        Assert.Contains("Network transmission, remote synchronization", result[6], StringComparison.Ordinal);
        Assert.Contains("credential activation: Disabled", result[6], StringComparison.Ordinal);
    }

    /// <summary>Host mutations and persistent original-state operations stay blocked.</summary>
    [Fact]
    public void ProtectedStatePolicyAndBackgroundWorkRemainDenied()
    {
        var result = ReadOnlySettingsIntegrationsEvidence.Read(Catalog.LoadEmbedded(), true, true, 10);
        Assert.Contains("Persistent Save, Apply, Reset to Windows Defaults", result[7], StringComparison.Ordinal);
        Assert.Contains("effective compliance Unknown", result[7], StringComparison.Ordinal);
    }

    /// <summary>Missing original catalog is an error, not empty evidence.</summary>
    [Fact]
    public void MissingOriginalCatalogFailsClosed()
    {
        Assert.Throws<ArgumentNullException>(() =>
            ReadOnlySettingsIntegrationsEvidence.Read(null!, true, true, 10));
    }

    /// <summary>Incomplete security catalog cannot be accepted even with a native runtime.</summary>
    /// <param name="retained">Number of retained original controls in the truncated catalog.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(37)]
    [InlineData(341)]
    public void TruncatedOriginalCatalogFailsClosed(int retained)
    {
        var original = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlySettingsIntegrationsEvidence.Read(original.Take(retained).ToArray(), true, true, 10));
    }

    /// <summary>Missing or invalid runtime capability must deny installation authority.</summary>
    /// <param name="isWindows">Whether the runtime reports Windows.</param>
    /// <param name="is64Bit">Whether the process is 64-bit.</param>
    /// <param name="major">Reported Windows runtime major version.</param>
    [Theory]
    [InlineData(false, true, 10)]
    [InlineData(true, false, 10)]
    [InlineData(true, true, 9)]
    [InlineData(true, true, 100)]
    public void UnsupportedNativeRuntimeNotQualified(bool isWindows, bool is64Bit, int major)
    {
        var result = ReadOnlySettingsIntegrationsEvidence.Read(
            Catalog.LoadEmbedded(), isWindows, is64Bit, major);
        Assert.Contains("Native process prerequisites: Not qualified", result[3], StringComparison.Ordinal);
        Assert.Contains("External integrations: Not configured", result[4], StringComparison.Ordinal);
    }
}
