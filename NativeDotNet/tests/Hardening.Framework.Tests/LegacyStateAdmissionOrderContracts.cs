// <copyright file="LegacyStateAdmissionOrderContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Xunit;

/// <summary>Ensures impossible catalog populations and malformed root structures fail before unsafe enumeration.</summary>
public sealed class LegacyStateAdmissionOrderContracts
{
    /// <summary>Rejects empty declared catalog identity sets without invoking an untrusted enumerator.</summary>
    [Fact]
    public void EmptyDeclaredCatalogIsRejectedBeforeEnumeration()
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(Fixture()), writable: false);
        var error = Assert.Throws<InvalidDataException>(() =>
            LegacyStateInspection.Inspect(stream, new HostileCatalog(throwsOnCount: false)));
        Assert.Contains("exact admitted embedded catalog", error.Message, StringComparison.Ordinal);
    }

    /// <summary>Rejects a null stream before consulting an untrusted catalog's Count or enumerator.</summary>
    [Fact]
    public void MissingStreamTakesPrecedenceOverUntrustedCatalog()
    {
        var error = Assert.Throws<ArgumentNullException>(() =>
            LegacyStateInspection.Inspect(null!, new HostileCatalog(throwsOnCount: true)));
        Assert.Equal("input", error.ParamName);
    }

    /// <summary>Rejects zero or repeated state objects with the actionable cardinality diagnostic.</summary>
    /// <param name="duplicate">Whether to add a duplicate rather than remove the object.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void StateObjectCardinalityIsExact(bool duplicate)
    {
        var document = XDocument.Parse(Fixture());
        var root = document.Root!;
        if (duplicate)
        {
            root.Add(new XElement(root.Elements().Single()));
        }
        else
        {
            root.RemoveNodes();
        }

        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(document.ToString()), writable: false);
        var error = Assert.Throws<InvalidDataException>(() =>
            LegacyStateInspection.Inspect(stream, Catalog.LoadEmbedded()));
        Assert.Contains("Expected one state object", error.Message, StringComparison.Ordinal);
    }

    /// <summary>Documents that successful XML document loading requires a real root before ReadFields is entered.</summary>
    [Fact]
    public void RootlessXmlIsRejectedByTheReader()
    {
        using var stream = new MemoryStream("<!-- no root element -->"u8.ToArray(), writable: false);
        Assert.Throws<XmlException>(() => LegacyStateInspection.Inspect(stream, Catalog.LoadEmbedded()));
    }

    private static string Fixture() => $"""
        <Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>
        <I32 N="Schema">1</I32><S N="CatalogHash">{Catalog.ExpectedHash}</S>
        <B N="Pending">false</B><S N="Preset">Minimum</S><S N="Mode">Custom</S>
        <S N="RunDir">fixture</S>
        <Obj N="Desired"><LST><S>R001</S></LST></Obj>
        <Obj N="Managed"><DCT><En><S N="Key">R001</S><Obj N="Value"><DCT/></Obj></En></DCT></Obj>
        </MS></Obj></Objs>
        """;

    private sealed class HostileCatalog(bool throwsOnCount) : IReadOnlyList<CatalogEntry>
    {
        public int Count => throwsOnCount
            ? throw new InvalidOperationException("Catalog count must not be reached.")
            : 0;

        public CatalogEntry this[int index] => throw new InvalidOperationException("No rows may be indexed.");

        public IEnumerator<CatalogEntry> GetEnumerator() =>
            throw new InvalidOperationException("Empty declared catalog must not be enumerated.");

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
