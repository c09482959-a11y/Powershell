// <copyright file="NativeThemeResourceContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Xml;
using System.Xml.Linq;
using Xunit;

/// <summary>Static, source-bound native WPF resource and fail-closed GUI contract checks.</summary>
public sealed class NativeThemeResourceContracts
{
    private static readonly XNamespace Presentation = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace Xaml = "http://schemas.microsoft.com/winfx/2006/xaml";

    /// <summary>Both palettes must expose exactly the same named reusable styles.</summary>
    [Fact]
    public void IndigoAndEnterpriseLightExposeTheSameStyleKeys()
    {
        string[] indigo = GetStyleKeys(Read("Themes/RefinedIndigo.xaml"));
        string[] light = GetStyleKeys(Read("Themes/EnterpriseLight.xaml"));
        Assert.NotEmpty(indigo);
        Assert.Equal(indigo, light);
        Assert.Contains("Indigo.RoundedButtonBaseStyle", indigo, StringComparer.Ordinal);
        Assert.Contains("Indigo.BlockedActionButtonStyle", indigo, StringComparer.Ordinal);
    }

    /// <summary>Retain shared editable text and selectable input WPF template parts.</summary>
    /// <param name="path">Read-only theme resource path.</param>
    /// <param name="requiredName">Expected named template part.</param>
    [Theory]
    [InlineData("Themes/RoundedTextInput.xaml", "PART_ContentHost")]
    [InlineData("Themes/RoundedSelectionControls.xaml", "PART_EditableTextBox")]
    [InlineData("Themes/RoundedSelectionControls.xaml", "PART_Popup")]
    public void RoundedControlsRetainAccessibleRequiredTemplateParts(
        string path, string requiredName)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(requiredName);
        XElement root = Read(path);
        Assert.NotEmpty(root.Descendants(Presentation + "ControlTemplate"));
        Assert.Contains(root.Descendants(), node =>
            string.Equals((string?)node.Attribute(Xaml + "Name"), requiredName, StringComparison.Ordinal));
        Assert.Contains(root.Descendants(), node =>
            node.Attribute("CornerRadius") is not null);
    }

    /// <summary>Critical unqualified policy actions remain visibly unavailable.</summary>
    /// <param name="name">Test input for the documented contract.</param>
    [Theory]
    [InlineData("ApplyBlockedButton")]
    [InlineData("ResetBlockedButton")]
    [InlineData("MicrosoftImportBlockedButton")]
    [InlineData("CisImportBlockedButton")]
    [InlineData("StigImportBlockedButton")]
    public void UnqualifiedActionButtonsRemainDisabledInTheNativeWindow(string name)
    {
        XElement window = Read("MainWindow.xaml");
        XElement button = Assert.Single(
            window.Descendants(Presentation + "Button"),
            x => string.Equals((string?)x.Attribute(Xaml + "Name"), name, StringComparison.Ordinal));
        Assert.Equal("False", (string?)button.Attribute("IsEnabled"));
    }

    /// <summary>Authoritative theme binding must be present at native app startup.</summary>
    [Fact]
    public void AppUsesTheApprovedNativeIndigoThemeByDefault()
    {
        XElement app = Read("App.xaml");
        Assert.Contains(app.Descendants(Presentation + "ResourceDictionary"), node =>
            string.Equals(
                (string?)node.Attribute("Source"),
                "Themes/RefinedIndigo.xaml",
                StringComparison.Ordinal));
    }

    /// <summary>Prevent malicious entity expansion in the structural audit itself.</summary>
    [Fact]
    public void ResourceScannerExplicitlyRejectsDocumentTypeDeclarations()
    {
        const string malicious = "<!DOCTYPE a [<!ENTITY test SYSTEM \"file:///c:/secret.txt\">]><a>&test;</a>";
        using var source = new StringReader(malicious);
        using XmlReader reader = XmlReader.Create(source, SecureReaderSettings());
        Assert.Throws<XmlException>(() => XDocument.Load(reader));
    }

    private static string[] GetStyleKeys(XElement root) =>
        root.Descendants(Presentation + "Style")
            .Select(x => (string?)x.Attribute(Xaml + "Key"))
            .Where(x => x is not null)
            .Select(x => x!)
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToArray();

    private static XElement Read(string relativePath)
    {
        string file = Path.Combine(
            AppContext.BaseDirectory,
            "XamlContractSources",
            relativePath.Replace('/', Path.DirectorySeparatorChar));
        using XmlReader reader = XmlReader.Create(file, SecureReaderSettings());
        return XDocument.Load(reader).Root
            ?? throw new InvalidDataException("Empty WPF resource file.");
    }

    private static XmlReaderSettings SecureReaderSettings() => new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
    };
}
