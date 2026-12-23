// <copyright file="LegacyXmlGrammarStressContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Xunit;

/// <summary>Seeded, bounded, read-only legacy XML grammar and metamorphic regression witnesses.</summary>
public sealed class LegacyXmlGrammarStressContracts
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/powershell/2004/04";

    /// <summary>Replays generated valid header and membership combinations against explicit expected values.</summary>
    /// <param name="seed">The frozen deterministic generator seed.</param>
    [Theory]
    [InlineData(79001)]
    [InlineData(79002)]
    [InlineData(79003)]
    [InlineData(79004)]
    public void GeneratedValidHeadersPreserveTheirDeclaredMeaning(int seed)
    {
        var random = new SeededSamples(seed);
        var catalog = Catalog.LoadEmbedded();
        var admitted = catalog.Take(8).Select(record => record.Id).ToArray();
        string[] presets = ["Minimum", "Medium", "Maximal"];
        string[] modes = ["Minimum", "Medium", "Maximal", "Custom"];
        for (int iteration = 0; iteration < 64; iteration++)
        {
            string preset = presets[random.Next(presets.Length)];
            string mode = modes[random.Next(modes.Length)];
            bool pending = random.Next(2) == 1;
            string[] desired = admitted.OrderBy(_ => random.Next()).Take(random.Next(1, 5)).ToArray();
            string[] managed = admitted.OrderBy(_ => random.Next()).Take(random.Next(1, 5)).ToArray();
            string runDirectory = "copied metadata only & <" + random.Next().ToString(System.Globalization.CultureInfo.InvariantCulture);
            XDocument document = Fixture(desired, managed, preset, mode, pending, runDirectory);
            var header = Inspect(document.ToString(SaveOptions.DisableFormatting), catalog);
            Assert.Equal(preset, header.Preset);
            Assert.Equal(mode, header.Mode);
            Assert.Equal(pending, header.Pending);
            Assert.Equal(desired.Length, header.DesiredCount);
            Assert.Equal(managed.Length, header.ManagedCount);
            Assert.Equal(desired.Order(StringComparer.Ordinal), header.DesiredIds, StringComparer.Ordinal);
            Assert.Equal(managed.Order(StringComparer.Ordinal), header.ManagedIds, StringComparer.Ordinal);
        }
    }

    /// <summary>Reordering independent properties and set-like ID collections must not change inspected identities.</summary>
    /// <param name="seed">The frozen deterministic generator seed.</param>
    [Theory]
    [InlineData(79011)]
    [InlineData(79012)]
    [InlineData(79013)]
    [InlineData(79014)]
    public void ReorderingMetadataAndIdentitySetsDoesNotChangeResults(int seed)
    {
        var random = new SeededSamples(seed);
        var catalog = Catalog.LoadEmbedded();
        string[] chosen = catalog.Take(6).Select(record => record.Id).ToArray();
        XDocument original = Fixture(chosen, chosen, "Medium", "Custom", false, "not-used");
        var expected = Inspect(original.ToString(SaveOptions.DisableFormatting), catalog);
        for (int iteration = 0; iteration < 50; iteration++)
        {
            var document = XDocument.Parse(original.ToString(SaveOptions.DisableFormatting));
            var properties = document.Root!.Element(Ns + "Obj")!.Element(Ns + "MS")!;
            properties.ReplaceNodes(properties.Elements().OrderBy(_ => random.Next()).Cast<object>().ToArray());
            var desired = properties.Elements().Single(element => string.Equals((string?)element.Attribute("N"), "Desired", StringComparison.Ordinal)).Element(Ns + "LST")!;
            desired.ReplaceNodes(desired.Elements().OrderBy(_ => random.Next()).Cast<object>().ToArray());
            var managed = properties.Elements().Single(element => string.Equals((string?)element.Attribute("N"), "Managed", StringComparison.Ordinal)).Element(Ns + "DCT")!;
            managed.ReplaceNodes(managed.Elements().OrderBy(_ => random.Next()).Cast<object>().ToArray());
            var actual = Inspect(document.ToString(SaveOptions.DisableFormatting), catalog);
            Assert.Equal(expected.Schema, actual.Schema);
            Assert.Equal(expected.CatalogHash, actual.CatalogHash);
            Assert.Equal(expected.Pending, actual.Pending);
            Assert.Equal(expected.Preset, actual.Preset);
            Assert.Equal(expected.Mode, actual.Mode);
            Assert.Equal(expected.DesiredCount, actual.DesiredCount);
            Assert.Equal(expected.ManagedCount, actual.ManagedCount);
            Assert.Equal(expected.DesiredIds.ToArray(), actual.DesiredIds.ToArray());
            Assert.Equal(expected.ManagedIds.ToArray(), actual.ManagedIds.ToArray());
        }
    }

    /// <summary>Generated well-formed but forbidden legacy XML must fail with a supported rejection type.</summary>
    /// <param name="seed">The frozen deterministic generator seed.</param>
    [Theory]
    [InlineData(79021)]
    [InlineData(79022)]
    [InlineData(79023)]
    [InlineData(79024)]
    public void GeneratedMalformedGrammarFailsClosed(int seed)
    {
        var random = new SeededSamples(seed);
        var catalog = Catalog.LoadEmbedded();
        string id = catalog[0].Id;
        for (int iteration = 0; iteration < 80; iteration++)
        {
            var document = Fixture([id], [id], "Minimum", "Custom", false, "copy-only");
            int variant = iteration % 8;
            var properties = document.Root!.Element(Ns + "Obj")!.Element(Ns + "MS")!;
            var chosen = properties.Elements().ToArray();
            switch (variant)
            {
                case 0:
                    properties.Add(new XElement(Ns + "S", new XAttribute("N", "Schema"), "1"));
                    break;
                case 1:
                    chosen.Single(e => string.Equals((string?)e.Attribute("N"), "Pending", StringComparison.Ordinal)).Value = "invalid-" + random.Next(10000);
                    break;
                case 2:
                    chosen.Single(e => string.Equals((string?)e.Attribute("N"), "CatalogHash", StringComparison.Ordinal)).Value = "not-the-admitted-catalog";
                    break;
                case 3:
                    chosen.Single(e => string.Equals((string?)e.Attribute("N"), "Mode", StringComparison.Ordinal)).Value = "wrong-" + random.Next(10000);
                    break;
                case 4:
                    chosen.Single(e => string.Equals((string?)e.Attribute("N"), "RunDir", StringComparison.Ordinal)).Name = Ns + "I32";
                    break;
                case 5:
                    var list = chosen.Single(e => string.Equals((string?)e.Attribute("N"), "Desired", StringComparison.Ordinal)).Element(Ns + "LST")!;
                    list.Add(new XElement(Ns + "S", "UNKNOWN-" + random.Next(10000)));
                    break;
                case 6:
                    var entry = chosen.Single(e => string.Equals((string?)e.Attribute("N"), "Managed", StringComparison.Ordinal)).Descendants(Ns + "En").Single();
                    entry.Elements().First().SetAttributeValue("N", "Wrong");
                    break;
                case 7:
                    document.Root!.Name = Ns + "Unexpected";
                    break;
                default:
                    throw new InvalidOperationException("Unknown generated grammar variant.");
            }

            string xml = document.ToString(SaveOptions.DisableFormatting);
            var exception = Record.Exception(() => Inspect(xml, catalog));
            Assert.True(
                exception is InvalidDataException or XmlException,
                $"Seed {seed}, iteration {iteration}, mutation {variant}: {exception.GetType().Name}");
        }
    }

    /// <summary>Empty, comment-only, incomplete and DTD-only streams must not bypass reader validation.</summary>
    [Fact]
    public void RootlessAndEntityInputsCannotBecomeStateObjects()
    {
        var catalog = Catalog.LoadEmbedded();
        string[] invalid =
        [
            string.Empty,
            " ",
            "<!-- copied non-state marker -->",
            "<?xml version=\"1.0\"?>",
            "<Objs",
            "<!DOCTYPE Objs [<!ENTITY example \"unsafe\">]><Objs/>",
        ];
        foreach (string xml in invalid)
        {
            var exception = Record.Exception(() => Inspect(xml, catalog));
            Assert.True(
                exception is XmlException,
                $"Reader accepted rootless or DTD input: {(exception is null ? "accepted" : exception.GetType().Name)}");
        }
    }

    private static LegacyStateHeader Inspect(string xml, IReadOnlyList<CatalogEntry> catalog)
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(xml), writable: false);
        return LegacyStateInspection.Inspect(stream, catalog);
    }

    private static XDocument Fixture(
        IReadOnlyList<string> desired,
        IReadOnlyList<string> managed,
        string preset,
        string mode,
        bool pending,
        string runDirectory)
    {
        var desiredList = new XElement(Ns + "LST", desired.Select(id => new XElement(Ns + "S", id)));
        var managedDictionary = new XElement(
            Ns + "DCT",
            managed.Select(id => new XElement(
                Ns + "En",
                new XElement(Ns + "S", new XAttribute("N", "Key"), id),
                new XElement(Ns + "Obj", new XAttribute("N", "Value"), new XElement(Ns + "DCT")))));
        var properties = new XElement(
            Ns + "MS",
            new XElement(Ns + "I32", new XAttribute("N", "Schema"), "1"),
            new XElement(Ns + "S", new XAttribute("N", "CatalogHash"), Catalog.ExpectedHash),
            new XElement(Ns + "B", new XAttribute("N", "Pending"), pending ? "true" : "false"),
            new XElement(Ns + "S", new XAttribute("N", "Preset"), preset),
            new XElement(Ns + "S", new XAttribute("N", "Mode"), mode),
            new XElement(Ns + "S", new XAttribute("N", "RunDir"), runDirectory),
            new XElement(Ns + "Obj", new XAttribute("N", "Desired"), desiredList),
            new XElement(Ns + "Obj", new XAttribute("N", "Managed"), managedDictionary));
        return new XDocument(new XElement(Ns + "Objs", new XElement(Ns + "Obj", properties)));
    }

    // Cryptographic-hash-derived test sampling is reproducible and does not use System.Random.
    private sealed class SeededSamples(int seed)
    {
        private int counter;

        public int Next() => this.Next(int.MaxValue);

        public int Next(int inclusiveMinimum, int exclusiveMaximum)
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(exclusiveMaximum, inclusiveMinimum);
            return checked(inclusiveMinimum + this.Next(exclusiveMaximum - inclusiveMinimum));
        }

        public int Next(int exclusiveMaximum)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(exclusiveMaximum);
            Span<byte> input = stackalloc byte[8];
            BinaryPrimitives.WriteInt32LittleEndian(input, seed);
            BinaryPrimitives.WriteInt32LittleEndian(input[4..], checked(this.counter++));
            Span<byte> digest = stackalloc byte[32];
            SHA256.HashData(input, digest);
            uint sample = BinaryPrimitives.ReadUInt32LittleEndian(digest);
            return (int)(sample % (uint)exclusiveMaximum);
        }
    }
}
