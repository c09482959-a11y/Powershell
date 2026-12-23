// <copyright file="LegacyStateMutationGapContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Xml;
using System.Xml.Linq;
using Xunit;

/// <summary>Independent fail-closed diagnostics and input-boundary contracts for copied legacy state.</summary>
public sealed class LegacyStateMutationGapContracts
{
    /// <summary>Preserves both supported pending-state markers without interpretation changes.</summary>
    /// <param name="value">The canonical wire marker.</param>
    /// <param name="expected">The expected parsed pending status.</param>
    [Theory]
    [InlineData("true", true)]
    [InlineData("false", false)]
    public void PendingMarkersArePreserved(string value, bool expected)
    {
        var header = Inspect(Fixture().Replace("<B N=\"Pending\">false</B>", $"<B N=\"Pending\">{value}</B>", StringComparison.Ordinal));
        Assert.Equal(expected, header.Pending);
    }

    /// <summary>Each malformed but well-formed XML field must identify the violated contract.</summary>
    /// <param name="original">One unique original fragment.</param>
    /// <param name="replacement">Its invalid substitution.</param>
    /// <param name="diagnostic">A stable meaningful diagnostic phrase.</param>
    [Theory]
    [InlineData("<I32 N=\"Schema\">1</I32>", "<S N=\"Schema\">1</S>", "Invalid state property: Schema")]
    [InlineData("<I32 N=\"Schema\">1</I32>", "<I32 N=\"Schema\">2</I32>", "Unsupported state schema")]
    [InlineData("<S N=\"CatalogHash\">", "<S N=\"CatalogHash\">BAD", "Legacy catalog hash mismatch")]
    [InlineData("<B N=\"Pending\">false</B>", "<B N=\"Pending\">maybe</B>", "Invalid pending marker")]
    [InlineData("<S N=\"Preset\">Minimum</S>", "<S N=\"Preset\">Other</S>", "Invalid selection mode")]
    [InlineData("<S N=\"RunDir\">fixture</S>", "<I32 N=\"RunDir\">5</I32>", "Invalid state property: RunDir")]
    [InlineData("<Obj N=\"Desired\"><LST><S>R001</S></LST></Obj>", "<S N=\"Desired\"><LST><S>R001</S></LST></S>", "Invalid state container: Desired")]
    [InlineData("<Obj N=\"Desired\"><LST><S>R001</S></LST></Obj>", "<Obj N=\"Desired\"><DCT><S>R001</S></DCT></Obj>", "Unsupported state container: Desired")]
    [InlineData("<S>R001</S>", "<S>R999999</S>", "Invalid or duplicate desired control")]
    [InlineData("<S N=\"Key\">R001</S>", "<S N=\"Wrong\">R001</S>", "Invalid managed record identity")]
    public void InvalidLegacyFieldsCarrySpecificDiagnostics(string original, string replacement, string diagnostic)
    {
        string source = Fixture();
        Assert.Contains(original, source, StringComparison.Ordinal);
        string altered = source.Replace(original, replacement, StringComparison.Ordinal);
        Assert.NotEqual(source, altered, StringComparer.Ordinal);
        var error = Assert.Throws<InvalidDataException>(() => Inspect(altered));
        Assert.Contains(diagnostic, error.Message, StringComparison.Ordinal);
    }

    /// <summary>Named parser branches must reject malformed root, object, property and dictionary shapes.</summary>
    /// <param name="variant">The corrupt structural item.</param>
    /// <param name="diagnostic">The independently expected failure family.</param>
    [Theory]
    [InlineData("wrong-root", "Unsupported CLIXML root")]
    [InlineData("wrong-object", "Expected one state object")]
    [InlineData("missing-properties", "Missing state properties")]
    [InlineData("unnamed-property", "Unnamed state property")]
    [InlineData("duplicate-property", "Duplicate state property")]
    [InlineData("missing-desired", "Unsupported state schema")]
    [InlineData("wrong-managed-entry", "Invalid managed dictionary entry")]
    public void InvalidStructuralPopulationCannotPass(string variant, string diagnostic)
    {
        XNamespace ns = "http://schemas.microsoft.com/powershell/2004/04";
        var document = XDocument.Parse(Fixture());
        var root = document.Root!;
        var main = root.Elements().Single();
        var properties = main.Elements(ns + "MS").Single();
        switch (variant)
        {
            case "wrong-root":
                root.Name = ns + "Other";
                break;
            case "wrong-object":
                main.Name = ns + "S";
                break;
            case "missing-properties":
                properties.Name = ns + "DCT";
                break;
            case "unnamed-property":
                properties.Elements().Single(element => string.Equals((string?)element.Attribute("N"), "RunDir", StringComparison.Ordinal)).Attribute("N")!.Remove();
                break;
            case "duplicate-property":
                properties.Add(new XElement(ns + "S", new XAttribute("N", "Mode"), "Custom"));
                break;
            case "missing-desired":
                properties.Elements().Single(element => string.Equals((string?)element.Attribute("N"), "Desired", StringComparison.Ordinal)).Remove();
                break;
            case "wrong-managed-entry":
                var managed = properties.Elements().Single(element => string.Equals((string?)element.Attribute("N"), "Managed", StringComparison.Ordinal));
                managed.Descendants(ns + "En").Single().Name = ns + "Obj";
                break;
            default:
                throw new InvalidOperationException("Unknown test fixture variant.");
        }

        var error = Assert.Throws<InvalidDataException>(() => Inspect(document.ToString()));
        Assert.Contains(diagnostic, error.Message, StringComparison.Ordinal);
    }

    /// <summary>Null inputs preserve the explicit parameter contract.</summary>
    [Fact]
    public void MissingStreamNamesTheRejectedInput()
    {
        var error = Assert.Throws<ArgumentNullException>(() =>
            LegacyStateInspection.Inspect(null!, Catalog.LoadEmbedded()));
        Assert.Equal("input", error.ParamName);
    }

    /// <summary>Invalid catalog size and identity are rejected with meaningful context.</summary>
    /// <param name="extra">Whether an extra duplicated row is present.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void InvalidCatalogMembershipIsExplicitlyRejected(bool extra)
    {
        var catalog = Catalog.LoadEmbedded();
        var changed = extra ? catalog.Append(catalog[0]).ToArray() : catalog.Skip(1).ToArray();
        using var stream = Stream(Fixture());
        var error = Assert.Throws<InvalidDataException>(() => LegacyStateInspection.Inspect(stream, changed));
        Assert.Contains("exact admitted embedded catalog", error.Message, StringComparison.Ordinal);
    }

    /// <summary>Reject DTD declarations rather than interpreting or resolving them.</summary>
    [Fact]
    public void XmlDocumentTypeIsRejected()
    {
        string input = "<!DOCTYPE Objs [<!ENTITY test \"untrusted\">]>" + Fixture();
        Assert.Throws<XmlException>(() => Inspect(input));
    }

    /// <summary>Reject excess structural nesting even where legacy managed payloads are not inspected.</summary>
    [Fact]
    public void ExcessivelyNestedManagedPayloadCannotPass()
    {
        string nested = string.Concat(Enumerable.Repeat("<Obj>", 70)) +
                        string.Concat(Enumerable.Repeat("</Obj>", 70));
        string source = Fixture();
        const string original = "<DCT/></Obj></En>";
        Assert.Contains(original, source, StringComparison.Ordinal);
        string altered = source.Replace(original, "<DCT>" + nested + "</DCT></Obj></En>", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Inspect(altered));
    }

    private static LegacyStateHeader Inspect(string xml)
    {
        using var stream = Stream(xml);
        return LegacyStateInspection.Inspect(stream, Catalog.LoadEmbedded());
    }

    private static MemoryStream Stream(string xml) => new(Encoding.UTF8.GetBytes(xml), writable: false);

    private static string Fixture() => $"""
        <Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>
        <I32 N="Schema">1</I32><S N="CatalogHash">{Catalog.ExpectedHash}</S>
        <B N="Pending">false</B><S N="Preset">Minimum</S><S N="Mode">Custom</S>
        <S N="RunDir">fixture</S><Obj N="Desired"><LST><S>R001</S></LST></Obj>
        <Obj N="Managed"><DCT><En><S N="Key">R001</S><Obj N="Value"><DCT/></Obj></En></DCT></Obj>
        </MS></Obj></Objs>
        """;
}
