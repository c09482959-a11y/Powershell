// <copyright file="RecoveryJournalUnknownKindFallbackContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Reflection;
using Xunit;

/// <summary>
/// Independently qualifies the defensive fallback that cannot be reached
/// through the admitted 342-record catalog's public capture path.
/// </summary>
public sealed class RecoveryJournalUnknownKindFallbackContracts
{
    /// <summary>
    /// A forged unknown kind cannot silently be ranked as a supported policy.
    /// Reflection is test-only; this does not bypass the application's catalog gate.
    /// </summary>
    [Fact]
    public void UnknownPolicyKindDefensiveFallbackHasExactDeniedDiagnostic()
    {
        MethodInfo? order = typeof(RecoveryJournal).GetMethod(
            "Order",
            BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(order);

        CatalogEntry forged = Catalog.LoadEmbedded()[0] with { Kind = "UnknownPolicyKind" };
        TargetInvocationException invocation = Assert.Throws<TargetInvocationException>(
            () => order.Invoke(null, [forged]));
        InvalidDataException cause = Assert.IsType<InvalidDataException>(invocation.InnerException);
        Assert.Equal("Unknown control kind.", cause.Message);
    }

    /// <summary>Proves the admitted catalog cannot itself reach the defensive fallback.</summary>
    [Fact]
    public void OriginalCatalogHasOnlyTheFourExplicitlySupportedControlKinds()
    {
        var allowed = new HashSet<string>(StringComparer.Ordinal)
        {
            "Registry",
            "Security",
            "Audit",
            "Local",
        };

        IReadOnlyList<CatalogEntry> catalog = Catalog.LoadEmbedded();
        Assert.Equal(342, catalog.Count);
        Assert.All(catalog, row => Assert.Contains(row.Kind, allowed));
        Assert.Equal(4, catalog.Select(row => row.Kind).Distinct(StringComparer.Ordinal).Count());
    }
}
