// <copyright file="ThemePalette.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;
using System.Windows.Media;

/// <summary>Switches between two bounded, native WPF visual palettes without changing application state.</summary>
internal static class ThemePalette
{
    private const string ResourceAssembly = "WindowsSecurityHardening.Preview";
    private const string IndigoFile = "RefinedIndigo.xaml";
    private const string LightFile = "EnterpriseLight.xaml";

    /// <summary>Uses the selected visual palette; never writes host configuration, settings or files.</summary>
    /// <param name="light">Bounded read-only source input used for qualification.</param>
    internal static void SetEnterpriseLight(bool light)
    {
        ResourceDictionary resources = Application.Current?.Resources
            ?? throw new InvalidOperationException("WPF application resources are unavailable.");
        var merged = resources.MergedDictionaries;
        if (merged.Count != 1 || merged[0].Source is not { } current ||
            (!current.OriginalString.EndsWith(IndigoFile, StringComparison.OrdinalIgnoreCase) &&
             !current.OriginalString.EndsWith(LightFile, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("Unexpected WPF theme resource owner.");
        }

        string target = light ? LightFile : IndigoFile;
        if (current.OriginalString.EndsWith(target, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        string packResourceUri = string.Concat(
            string.Concat("pack", Uri.SchemeDelimiter, "application:,,,/"),
            ResourceAssembly,
            ";component/Themes/",
            target);
        var replacement = new ResourceDictionary
        {
            Source = new Uri(packResourceUri, UriKind.Absolute),
        };

        if (replacement["Indigo.WindowBackground"] is not SolidColorBrush background ||
            replacement["Indigo.PanelStyle"] is not Style ||
            replacement["Indigo.NavigationButtonStyle"] is not Style ||
            replacement["Indigo.BlockedActionButtonStyle"] is not Style blocked ||
            background.Color != (light ? Color.FromRgb(0xF6, 0xF8, 0xFD) : Color.FromRgb(0x0D, 0x10, 0x30)))
        {
            throw new InvalidOperationException("Unexpected or incomplete WPF appearance palette.");
        }

        var denied = new System.Windows.Controls.Button { Style = blocked };
        if (denied.IsEnabled)
        {
            throw new InvalidOperationException("Appearance selection enabled an unqualified action.");
        }

        merged[0] = replacement;
    }
}
