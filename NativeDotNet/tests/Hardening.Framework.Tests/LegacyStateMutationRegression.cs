// <copyright file="LegacyStateMutationRegression.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Xml.Linq;
using Xunit;
using Xunit.Abstractions;

/// <summary>Contract-level regression cases for bounded, read-only legacy state inspection.</summary>
public sealed class LegacyStateMutationRegression
{
    private readonly ITestOutputHelper testOutput;

    /// <summary>Initializes a new instance of the <see cref="LegacyStateMutationRegression"/> class.</summary>
    /// <param name="output">The xUnit per-test diagnostic sink.</param>
    public LegacyStateMutationRegression(ITestOutputHelper output) => this.testOutput = output;

    /// <summary>Every approved preset and mode is accepted without granting restoration authority.</summary>
    /// <param name="preset">The admitted preset.</param>
    /// <param name="mode">The admitted selection mode.</param>
    [Theory]
    [InlineData("Minimum", "Minimum")]
    [InlineData("Medium", "Medium")]
    [InlineData("Maximal", "Maximal")]
    [InlineData("Minimum", "Custom")]
    [InlineData("Maximal", "Custom")]
    public void AdmittedModesRemainInspectable(string preset, string mode)
    {
        var header = Inspect(Fixture(preset, mode));
        Assert.Equal(preset, header.Preset);
        Assert.Equal(mode, header.Mode);
        Assert.Equal("R001", Assert.Single(header.DesiredIds));
        Assert.Equal("R001", Assert.Single(header.ManagedIds));
    }

    /// <summary>Rejects invalid or mixed-case selection strings without falling back to a privileged mode.</summary>
    /// <param name="preset">The supplied preset.</param>
    /// <param name="mode">The supplied mode.</param>
    /// <param name="scenario">An ASCII label that distinguishes otherwise ambiguous Unicode test identities.</param>
    [Theory]
    [InlineData("Other", "Custom", "unknown-preset")]
    [InlineData("", "Custom", "empty-preset")]
    [InlineData("minimum", "Custom", "lowercase-preset")]
    [InlineData("Minimum", "Other", "unknown-mode")]
    [InlineData("Minimum", "", "empty-mode")]
    [InlineData("Minimum", "custom", "lowercase-mode")]
    [InlineData("Other", "Other", "both-unknown")]
    public void RejectedModesFailClosed(string preset, string mode, string scenario)
    {
        this.testOutput.WriteLine(scenario);
        Assert.Throws<InvalidDataException>(() => Inspect(Fixture(preset, mode)));
    }

    /// <summary>Rejects structurally valid XML with tampered fields and containers.</summary>
    /// <param name="original">A unique authentic XML fragment.</param>
    /// <param name="altered">The malicious substitute.</param>
    [Theory]
    [InlineData("<I32 N=\"Schema\">1</I32>", "<I32 N=\"Schema\">2</I32>")]
    [InlineData("<I32 N=\"Schema\">1</I32>", "<S N=\"Schema\">1</S>")]
    [InlineData("<I32 N=\"Schema\">1</I32>", "<I32 N=\"Schema\"><S>1</S></I32>")]
    [InlineData("<B N=\"Pending\">false</B>", "<S N=\"Pending\">false</S>")]
    [InlineData("<B N=\"Pending\">false</B>", "<B N=\"Pending\">False</B>")]
    [InlineData("<S N=\"RunDir\">fixture</S>", "<I32 N=\"RunDir\">5</I32>")]
    [InlineData("<S N=\"RunDir\">fixture</S>", "<S N=\"RunDir\"><S>fixture</S></S>")]
    [InlineData("<S>R001</S>", "<I32>R001</I32>")]
    [InlineData("<S>R001</S>", "<S><S>R001</S></S>")]
    [InlineData("<S N=\"Key\">R001</S>", "<I32 N=\"Key\">R001</I32>")]
    [InlineData("<S N=\"Key\">R001</S>", "<S N=\"Key\"><S>R001</S></S>")]
    [InlineData("<Obj N=\"Value\"><DCT/></Obj>", "<S N=\"Value\"><DCT/></S>")]
    public void AlteredStateDocumentCannotPass(string original, string altered)
    {
        var fixture = Fixture();
        Assert.Contains(original, fixture, StringComparison.Ordinal);
        string modified = fixture.Replace(original, altered, StringComparison.Ordinal);
        Assert.NotEqual(fixture, modified, StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() => Inspect(modified));
    }

    /// <summary>Even well-formed XML cannot substitute a scalar or different list kind for a required container.</summary>
    /// <param name="property">The targeted state container.</param>
    /// <param name="outer">The replacement outer element name.</param>
    /// <param name="inner">The replacement nested container name, if changed.</param>
    [Theory]
    [InlineData("Desired", "S", "LST")]
    [InlineData("Managed", "S", "DCT")]
    [InlineData("Desired", "Obj", "DCT")]
    [InlineData("Managed", "Obj", "LST")]
    public void WrongStateContainerKindsCannotPass(string property, string outer, string inner)
    {
        XNamespace ns = "http://schemas.microsoft.com/powershell/2004/04";
        var document = XDocument.Parse(Fixture());
        var target = document.Descendants(ns + "Obj")
            .Single(element => string.Equals((string?)element.Attribute("N"), property, StringComparison.Ordinal));
        target.Name = ns + outer;
        target.Elements().Single().Name = ns + inner;
        Assert.Throws<InvalidDataException>(() => Inspect(document.ToString()));
    }

    /// <summary>Rejects an extra top-level property even when the required eight are present.</summary>
    [Fact]
    public void ExtraStateFieldCannotPass()
    {
        string altered = Fixture().Replace("</MS>", "<S N=\"Unexpected\">x</S></MS>", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => Inspect(altered));
    }

    /// <summary>Protects canonical ordering independently of the XML's input order.</summary>
    [Fact]
    public void ReturnedControlIdentitiesAreCanonicalAndSorted()
    {
        var catalog = Catalog.LoadEmbedded();
        var pair = catalog.Select(row => row.Id).Order(StringComparer.Ordinal).Take(2).ToArray();
        Assert.Equal(2, pair.Length);
        string first = pair[0];
        string second = pair[1];
        string desired = $"<Obj N=\"Desired\"><LST><S>{second}</S><S>{first}</S></LST></Obj>";
        string managed = $"<Obj N=\"Managed\"><DCT><En><S N=\"Key\">{second}</S><Obj N=\"Value\"><DCT/></Obj></En><En><S N=\"Key\">{first}</S><Obj N=\"Value\"><DCT/></Obj></En></DCT></Obj>";
        string input = Fixture().Replace("<Obj N=\"Desired\"><LST><S>R001</S></LST></Obj>", desired, StringComparison.Ordinal)
            .Replace("<Obj N=\"Managed\"><DCT><En><S N=\"Key\">R001</S><Obj N=\"Value\"><DCT/></Obj></En></DCT></Obj>", managed, StringComparison.Ordinal);
        var header = Inspect(input);
        Assert.Equal(pair, header.DesiredIds);
        Assert.Equal(pair, header.ManagedIds);
    }

    private static LegacyStateHeader Inspect(string xml)
    {
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(xml), writable: false);
        return LegacyStateInspection.Inspect(input, Catalog.LoadEmbedded());
    }

    private static string Fixture(string preset = "Minimum", string mode = "Custom") => $$"""
        <Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>
        <I32 N="Schema">1</I32>
        <S N="CatalogHash">{{Catalog.ExpectedHash}}</S>
        <B N="Pending">false</B>
        <S N="Preset">{{preset}}</S><S N="Mode">{{mode}}</S>
        <S N="RunDir">fixture</S>
        <Obj N="Desired"><LST><S>R001</S></LST></Obj>
        <Obj N="Managed"><DCT><En><S N="Key">R001</S><Obj N="Value"><DCT/></Obj></En></DCT></Obj>
        </MS></Obj></Objs>
        """;
}
