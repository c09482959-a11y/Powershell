// <copyright file="DefaultResetFieldForgeryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Exhaustive read-only forged-field regression tests over all 342 original catalog entries.</summary>
public sealed class DefaultResetFieldForgeryContracts
{
    /// <summary>Every altered canonical field stays unadmitted without an invented Windows default.</summary>
    /// <param name="field">One field of the original immutable control record.</param>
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
    public void EveryOriginalControlRejectsAlteredField(string field)
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Equal(342, catalog.Count);
        foreach (var original in catalog)
        {
            var forged = field switch
            {
                "Id" => original with { Id = original.Id + "-FORGED" },
                "Kind" => original with { Kind = original.Kind + "-FORGED" },
                "Category" => original with { Category = original.Category + "-FORGED" },
                "Topic" => original with { Topic = original.Topic + "-FORGED" },
                "Label" => original with { Label = original.Label + "-FORGED" },
                "Scope" => original with { Scope = original.Scope + "-FORGED" },
                "Key" => original with { Key = original.Key + "-FORGED" },
                "Name" => original with { Name = original.Name + "-FORGED" },
                "Value" => original with { Value = original.Value + "-FORGED" },
                "Tier" => original with { Tier = original.Tier + "-FORGED" },
                "Page" => original with { Page = original.Page + "-FORGED" },
                "Reference" => original with { Reference = original.Reference + "-FORGED" },
                "Pros" => original with { Pros = original.Pros + "-FORGED" },
                "Cons" => original with { Cons = original.Cons + "-FORGED" },
                "Evidence" => original with { Evidence = original.Evidence + "-FORGED" },
                "MinBuild" => original with { MinBuild = original.MinBuild is null ? 1 : null },
                "CustomOnly" => original with { CustomOnly = !original.CustomOnly },
                _ => throw new ArgumentOutOfRangeException(nameof(field)),
            };
            Assert.False(Equals(original, forged));
            var disposition = DefaultResetMapping.Inspect(forged);
            Assert.Same(forged, disposition.Control);
            Assert.False(disposition.CanReset);
            Assert.StartsWith("Unadmitted", disposition.Status, StringComparison.Ordinal);
            Assert.Null(disposition.VerifiedDefaultPolicyState);
            Assert.Null(disposition.VerifiedDefaultEffectiveState);
        }
    }
}
