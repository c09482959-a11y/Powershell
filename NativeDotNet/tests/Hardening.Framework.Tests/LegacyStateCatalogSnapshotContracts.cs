// <copyright file="LegacyStateCatalogSnapshotContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using System.Text;
using System.Xml;
using Xunit;

/// <summary>Untrusted legacy catalog snapshots must be bounded and reused after validation.</summary>
public sealed class LegacyStateCatalogSnapshotContracts
{
    /// <summary>A dishonest oversized count fails before the enumerator can be invoked.</summary>
    [Fact]
    public void OversizedDeclaredCatalogCountIsRejectedBeforeEnumeration()
    {
        var original = Catalog.LoadEmbedded();
        var caller = new CatalogSequence(original, count: 1_000_000, mode: 0);
        using var stream = Stream();
        Assert.Throws<InvalidDataException>(() => LegacyStateInspection.Inspect(stream, caller));
        Assert.Equal(0, caller.ItemsVisited);
        Assert.Equal(0, caller.Enumerations);
    }

    /// <summary>The very first extra catalog item stops an otherwise overlong enumeration.</summary>
    [Fact]
    public void SurplusCatalogEnumerationIsRejectedAtCanonicalBound()
    {
        var original = Catalog.LoadEmbedded();
        var caller = new CatalogSequence(original, count: original.Count, mode: 1);
        using var stream = Stream();
        Assert.Throws<InvalidDataException>(() => LegacyStateInspection.Inspect(stream, caller));
        Assert.Equal(original.Count + 1, caller.ItemsVisited);
        Assert.Equal(1, caller.Enumerations);
    }

    /// <summary>The catalog used to inspect managed IDs is the same catalog that was admitted.</summary>
    [Fact]
    public void CatalogIdsAreNotReEnumeratedAfterAdmission()
    {
        var original = Catalog.LoadEmbedded();
        var caller = new CatalogSequence(original, count: original.Count, mode: 2);
        using var stream = Stream();
        var header = LegacyStateInspection.Inspect(stream, caller);
        Assert.Equal(1, header.DesiredCount);
        Assert.Equal("R001", Assert.Single(header.DesiredIds));
        Assert.Equal("R001", Assert.Single(header.ManagedIds));
        Assert.Equal(1, caller.Enumerations);
        Assert.Equal(original.Count, caller.ItemsVisited);
    }

    /// <summary>A missing final catalog record never qualifies as an exact original catalog.</summary>
    [Fact]
    public void TruncatedCatalogCannotPassHonestCount()
    {
        var original = Catalog.LoadEmbedded();
        var caller = new CatalogSequence(original, count: original.Count, mode: 3);
        using var stream = Stream();
        Assert.Throws<InvalidDataException>(() => LegacyStateInspection.Inspect(stream, caller));
        Assert.Equal(original.Count - 1, caller.ItemsVisited);
    }

    /// <summary>Legitimate order differences remain supported without broadening catalog authority.</summary>
    [Fact]
    public void ReorderedCanonicalCatalogRemainsInspectable()
    {
        var original = Catalog.LoadEmbedded();
        var caller = original.Reverse().ToArray();
        using var stream = Stream();
        var header = LegacyStateInspection.Inspect(stream, caller);
        Assert.Equal(1, header.DesiredCount);
        Assert.Equal(1, header.ManagedCount);
    }

    /// <summary>Valid XML exceeding the reader's document bound must fail before interpreting managed state.</summary>
    [Fact]
    public void OversizedWellFormedLegacyXmlDocumentIsRejected()
    {
        using var oversized = Stream(new string('A', 4_000_100));
        Assert.Throws<XmlException>(() => LegacyStateInspection.Inspect(oversized, Catalog.LoadEmbedded()));
    }

    private static MemoryStream Stream(string runDirectory = "fixture")
    {
        string xml = $"""
            <Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>
            <I32 N="Schema">1</I32><S N="CatalogHash">{Catalog.ExpectedHash}</S>
            <B N="Pending">false</B><S N="Preset">Minimum</S><S N="Mode">Custom</S>
            <S N="RunDir">{runDirectory}</S>
            <Obj N="Desired"><LST><S>R001</S></LST></Obj>
            <Obj N="Managed"><DCT><En><S N="Key">R001</S><Obj N="Value"><DCT/></Obj></En></DCT></Obj>
            </MS></Obj></Objs>
            """;
        return new MemoryStream(Encoding.UTF8.GetBytes(xml), writable: false);
    }

    private sealed class CatalogSequence(IReadOnlyList<CatalogEntry> original, int count, int mode) : IReadOnlyList<CatalogEntry>
    {
        public int Count => count;

        public int Enumerations { get; private set; }

        public int ItemsVisited { get; private set; }

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            this.Enumerations++;
            for (int index = 0; index < original.Count - (mode == 3 ? 1 : 0); index++)
            {
                this.ItemsVisited++;
                if (mode == 2 && this.Enumerations >= 3 && string.Equals(original[index].Id, "R001", StringComparison.Ordinal))
                {
                    yield return original[index] with { Id = "X999" };
                }
                else
                {
                    yield return original[index];
                }
            }

            if (mode == 1)
            {
                this.ItemsVisited++;
                yield return original[0];
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
