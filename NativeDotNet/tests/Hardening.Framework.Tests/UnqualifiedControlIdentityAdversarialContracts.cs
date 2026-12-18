// <copyright file="UnqualifiedControlIdentityAdversarialContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Privileged;
using Xunit;

/// <summary>Proves the original 342 controls cannot acquire selection or reset authority from forged records.</summary>
public sealed class UnqualifiedControlIdentityAdversarialContracts
{
    /// <summary>Any alteration to any original record field remains ineligible, across the entire original catalog.</summary>
    /// <param name="field">The one deliberately corrupted original record field.</param>
    [Theory]
    [InlineData("Id")]
    [InlineData("Kind")]
    [InlineData("Category")]
    [InlineData("Topic")]
    [InlineData("Label")]
    [InlineData("Scope")]
    [InlineData("Key")]
    [InlineData("Name")]
    [InlineData("Value")]
    [InlineData("Tier")]
    [InlineData("Page")]
    [InlineData("Reference")]
    [InlineData("Pros")]
    [InlineData("Cons")]
    [InlineData("Evidence")]
    [InlineData("MinBuild")]
    [InlineData("CustomOnly")]
    public void EveryAlteredOriginalRecordRemainsUnadmitted(string field)
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Equal(342, catalog.Count);
        foreach (var original in catalog)
        {
            CatalogEntry forged = Change(original, field);
            Assert.NotEqual(original, forged);
            var selection = RuleQualificationRegistry.Inspect(forged);
            var reset = DefaultResetMapping.Inspect(forged);
            Assert.False(selection.CanSelect);
            Assert.False(reset.CanReset);
            Assert.Null(reset.VerifiedDefaultPolicyState);
            Assert.Null(reset.VerifiedDefaultEffectiveState);
            Assert.StartsWith("Unadmitted", selection.Status, StringComparison.Ordinal);
            Assert.StartsWith("Unadmitted", reset.Status, StringComparison.Ordinal);
        }
    }

    /// <summary>The catalog's distinct four control kinds cannot authorize native broker mutation.</summary>
    /// <param name="action">The proposed policy mutation action.</param>
    [Theory]
    [InlineData("Apply")]
    [InlineData("Reset")]
    public void EveryOriginalKindRemainsDeniedByNativeBroker(string action)
    {
        var catalog = Catalog.LoadEmbedded();
        foreach (var kind in new[] { "Registry", "Security", "Audit", "Local" })
        {
            var row = Assert.Single(catalog.Where(x => string.Equals(x.Kind, kind, StringComparison.Ordinal)).Take(1));
            var intent = new MutationEnvelope(Guid.NewGuid(), action, Catalog.ExpectedHash, [row.Id]);
            Assert.False(BrokerAdmissionGate.Assess(intent).Permitted);
            Assert.False(RuleQualificationRegistry.Inspect(row).CanSelect);
            Assert.False(DefaultResetMapping.Inspect(row).CanReset);
        }
    }

    /// <summary>Case tricks, padded IDs and unknown IDs cannot expand the managed reset scope.</summary>
    /// <param name="id">A noncanonical managed identity.</param>
    [Theory]
    [InlineData("r001")]
    [InlineData(" R001")]
    [InlineData("R001 ")]
    [InlineData("X999")]
    public void ManagedResetScopeRejectsIdentityConfusion(string id)
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { id };
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, managed));
    }

    /// <summary>Swapped or duplicated catalog entries cannot authorize a reset or historical preset.</summary>
    [Fact]
    public void NoncanonicalCatalogOrderingAndDuplicateIdentityFailClosed()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        (catalog[0], catalog[1]) = (catalog[1], catalog[0]);
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForCatalog(catalog));
        Assert.Throws<InvalidDataException>(() => RuleQualificationRegistry.Nonqualified(catalog));
        catalog[1] = catalog[0];
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, new HashSet<string>(StringComparer.Ordinal)));
        Assert.Throws<InvalidDataException>(() => RuleQualificationRegistry.ForPreset(catalog, Preset.Maximal, 26300));
    }

    private static CatalogEntry Change(CatalogEntry item, string field) => field switch
    {
        "Id" => item with { Id = item.Id + "!" },
        "Kind" => item with { Kind = item.Kind + "!" },
        "Category" => item with { Category = item.Category + "!" },
        "Topic" => item with { Topic = item.Topic + "!" },
        "Label" => item with { Label = item.Label + "!" },
        "Scope" => item with { Scope = item.Scope + "!" },
        "Key" => item with { Key = item.Key + "!" },
        "Name" => item with { Name = item.Name + "!" },
        "Value" => item with { Value = item.Value + "!" },
        "Tier" => item with { Tier = item.Tier + "!" },
        "Page" => item with { Page = item.Page + "!" },
        "Reference" => item with { Reference = (item.Reference ?? string.Empty) + "!" },
        "Pros" => item with { Pros = (item.Pros ?? string.Empty) + "!" },
        "Cons" => item with { Cons = (item.Cons ?? string.Empty) + "!" },
        "Evidence" => item with { Evidence = (item.Evidence ?? string.Empty) + "!" },
        "MinBuild" => item with { MinBuild = item.MinBuild == int.MaxValue ? null : (item.MinBuild ?? 0) + 1 },
        "CustomOnly" => item with { CustomOnly = !item.CustomOnly },
        _ => throw new ArgumentOutOfRangeException(nameof(field)),
    };
}
