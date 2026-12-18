// <copyright file="OriginalIdentityAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Hardening.Domain;
using Xunit;

/// <summary>Prevents unreviewed identity substitutions in the fixed 342-record original catalog.</summary>
public sealed class OriginalIdentityAdmissionContracts
{
    /// <summary>An unknown identifier must not borrow another original control's policy definition.</summary>
    /// <param name="replacement">The malformed original identity to replace R001.</param>
    [Theory]
    [InlineData("X001")]
    [InlineData("R000")]
    [InlineData("R285")]
    [InlineData("S032")]
    [InlineData("A020")]
    [InlineData("L004")]
    [InlineData("C006")]
    [InlineData("r001")]
    [InlineData("R99A")]
    public void CatalogRejectsSubstitutedOriginalIdentity(string replacement)
    {
        var original = Catalog.LoadEmbedded();
        var json = JsonSerializer.Serialize(original);
        var document = JsonNode.Parse(json)!.AsArray();
        document[0]!.AsObject()["Id"] = replacement;
        var candidate = Encoding.UTF8.GetBytes(document.ToJsonString());
        var exception = Assert.Throws<InvalidDataException>(() => Catalog.Parse(candidate));
        Assert.Equal("Invalid catalog record: " + replacement, exception.Message);
    }


    /// <summary>Valid original IDs cannot be swapped across distinct original policy targets.</summary>
    [Fact]
    public void RecognizedIdsCannotBeSwappedBetweenOriginalPolicyTargets()
    {
        var fixture = JsonNode.Parse(JsonSerializer.Serialize(Catalog.LoadEmbedded()))!.AsArray();
        fixture[0]!.AsObject()["Id"] = "R002";
        fixture[1]!.AsObject()["Id"] = "R001";
        Assert.Throws<InvalidDataException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(fixture.ToJsonString())));
    }

    /// <summary>Immutable identity fields cannot be rebound while retaining a valid original ID.</summary>
    /// <param name="field">An identity-defining field.</param>
    /// <param name="replacement">A syntactically accepted replacement.</param>
    [Theory]
    [InlineData("Name", "ReboundOriginalTarget")]
    [InlineData("Key", "Software\\Policies\\ReboundOriginalTarget")]
    [InlineData("Scope", "User")]
    [InlineData("Value", "DWORD:2")]
    public void OriginalPolicyTargetCannotBeRebound(string field, string replacement)
    {
        var fixture = JsonNode.Parse(JsonSerializer.Serialize(Catalog.LoadEmbedded()))!.AsArray();
        fixture[0]!.AsObject()[field] = replacement;
        Assert.Throws<InvalidDataException>(() => Catalog.Parse(Encoding.UTF8.GetBytes(fixture.ToJsonString())));
    }

    /// <summary>All 342 known original identity slots must remain represented, not merely the class totals.</summary>
    [Fact]
    public void EmbeddedOriginalIdentitySetIsComplete()
    {
        var ids = Catalog.LoadEmbedded().Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        Assert.Equal(342, ids.Count);
        foreach (var (prefix, count) in new[] { ('R', 284), ('S', 31), ('A', 19), ('L', 3), ('C', 5) })
        {
            for (var i = 1; i <= count; i++)
            {
                var id = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{prefix}{i:D3}");
                Assert.Contains(id, ids);
            }
        }
    }
}
