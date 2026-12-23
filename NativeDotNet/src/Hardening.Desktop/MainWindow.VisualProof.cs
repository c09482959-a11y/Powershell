// <copyright file="MainWindow.VisualProof.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.IO;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

/// <content>
/// Renders every native WPF navigation surface at a fixed evidence viewport with no host-policy
/// operations, user preference Save, background scanning or OS-wide window activation.
/// </content>
internal sealed partial class MainWindow
{
    /// <summary>
    /// Generate a bounded in-memory rendering census. Optionally export PNGs in a dedicated
    /// scratch child of the running binary's base directory, never a user profile/config folder.
    /// </summary>
    /// <param name="exportScratch">Whether to export test-only visual screenshots.</param>
    /// <returns>Bounded noninteractive WPF visual proof.</returns>
    internal WpfVisualProofResult CaptureNoninteractiveVisualProof(bool exportScratch)
    {
        if (this.IndigoNavigation.Items.Count != 20 || this.ThemeChoiceBox.Items.Count != 2 ||
            this.ApplyBlockedButton.IsEnabled || this.ResetBlockedButton.IsEnabled)
        {
            throw new InvalidOperationException("Unexpected navigation or privileged-action state.");
        }

        string? output = CreateVisualEvidenceScratchPath(exportScratch);

        const int width = 1672;
        const int height = 941;
        const int maximumFrameBytes = 4_000_000;
        var observations = new List<WpfVisualFrameEvidence>(40);
        try
        {
            for (int theme = 0; theme < 2; theme++)
            {
                this.ThemeChoiceBox.SelectedIndex = theme;
                if (this.ApplyBlockedButton.IsEnabled || this.ResetBlockedButton.IsEnabled)
                {
                    throw new InvalidOperationException("Appearance change enabled privileged actions.");
                }

                for (int page = 0; page < 20; page++)
                {
                    this.RenderVisualPageFrame(theme, page, observations, width, height, maximumFrameBytes, output);
                }
            }
        }
        finally
        {
            this.ThemeChoiceBox.SelectedIndex = 0;
            this.IndigoNavigation.SelectedIndex = 3;
        }

        VerifyVisualCensus(observations, width, height);

        return new(observations, output);
    }

    private static string? CreateVisualEvidenceScratchPath(bool exportScratch)
    {
        string? output = null;
        if (exportScratch)
        {
            string basePath = Path.GetFullPath(AppContext.BaseDirectory);
            if (!basePath.Contains(
                    $"{Path.DirectorySeparatorChar}Scratch{Path.DirectorySeparatorChar}",
                    StringComparison.OrdinalIgnoreCase) ||
                !basePath.Contains(
                    $"{Path.DirectorySeparatorChar}NativeDotNet{Path.DirectorySeparatorChar}",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Native visual PNG export is restricted to a disposable build tree.");
            }

            output = Path.Combine(basePath, "NativeVisualEvidenceScratch");
            if (Directory.Exists(output))
            {
                throw new InvalidOperationException("Visual evidence must use a new empty export directory.");
            }

            Directory.CreateDirectory(output);
        }

        return output;
    }

    private static byte[] RenderVisualPng(FrameworkElement surface, int width, int height, int maximumFrameBytes)
    {
        var image = new RenderTargetBitmap(
            width, height, 96, 96, PixelFormats.Pbgra32);
        image.Render(surface);
        image.Freeze();

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(image));
        using var memory = new MemoryStream();
        encoder.Save(memory);
        byte[] png = memory.ToArray();
        if (png.Length < 1000 || png.Length > maximumFrameBytes)
        {
            throw new InvalidOperationException("Visual evidence frame size outside bounds.");
        }

        return png;
    }

    private static void RecordVisualFrame(List<WpfVisualFrameEvidence> observations, int theme, int page, byte[] png, int width, int height, string? output)
    {
        string suffix = page switch
        {
            0 => "Dashboard",
            3 => "PolicyManagement",
            4 => "ApplicationControl",
            _ => "Navigation",
        };
        string name = $"{(theme == 0 ? "Indigo" : "EnterpriseLight")}_{page:D2}_{suffix}.png";
        string digest = Convert.ToHexStringLower(SHA256.HashData(png));
        observations.Add(new(theme, page, name, digest, png.Length, width, height));

        if (output is not null)
        {
            string destination = Path.Combine(output, name);
            if (File.Exists(destination))
            {
                throw new InvalidOperationException("Visual evidence file collision.");
            }

            File.WriteAllBytes(destination, png);
            if (!string.Equals(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(destination))), digest, StringComparison.Ordinal))
            {
                throw new InvalidDataException("PNG file integrity verification failed.");
            }
        }
    }

    private static void VerifyVisualCensus(List<WpfVisualFrameEvidence> observations, int width, int height)
    {
        if (observations.Count != 40 ||
            observations.Any(v => v.Width != width || v.Height != height) ||
            observations.Select(static v => v.FileName).Distinct(StringComparer.Ordinal).Count() != 40)
        {
            throw new InvalidOperationException("Incomplete 20-page by two-theme render census.");
        }

        if (observations.Select(static v => v.Sha256).Distinct(StringComparer.Ordinal).Count() < 8)
        {
            throw new InvalidOperationException("WPF render census is unexpectedly undifferentiated.");
        }
    }

    private void VerifyVisualReadOnlyAppControlBoundaries(int page)
    {
        // The source-only Application Control workspace must appear on its own page
        // and nowhere else. No mockup policy states or enablement may be inferred.
        if ((this.AppControlReadOnlyWorkspace.Visibility == Visibility.Visible) != (page == 4) ||
            this.AppControlEvidenceTabs.Items.Count != 5 ||
            !this.AppControlSourceStatusText.Text.StartsWith("Unknown", StringComparison.Ordinal) ||
            this.ApplyBlockedButton.IsEnabled || this.ResetBlockedButton.IsEnabled)
        {
            throw new InvalidOperationException(
                "Application Control read-only page boundary or unknown-state contract failed.");
        }
    }

    private void VerifyVisualPolicyTabs()
    {
        this.PolicyDetailsTabs.ApplyTemplate();
        if (this.PolicyDetailsTabs.Items.Count != 4 ||
            this.PolicyDetailsTabs.SelectedIndex != 0 ||
            this.PolicyDetailsTabs.Template.FindName(
                "PolicyDetailsTabContentBorder", this.PolicyDetailsTabs) is not
                System.Windows.Controls.Border policyTabPanel ||
            policyTabPanel.Background is not SolidColorBrush policyPanelBrush ||
            this.TryFindResource("Indigo.PanelBackground") is not SolidColorBrush expectedPolicyPanelBrush ||
            policyPanelBrush.Color != expectedPolicyPanelBrush.Color ||
            this.PolicyDetailsTabs.Foreground is not SolidColorBrush policyTabTextBrush ||
            this.TryFindResource("Indigo.TextPrimary") is not SolidColorBrush expectedPolicyTextBrush ||
            policyTabTextBrush.Color != expectedPolicyTextBrush.Color)
        {
            throw new InvalidOperationException(
                "Policy detail tabs or current-theme foreground/background contract failed.");
        }

        string[] expectedPolicyDetailSections =
            ["Overview", "Technical", "Impact", "References"];
        for (int section = 0; section < expectedPolicyDetailSections.Length; section++)
        {
            if (this.PolicyDetailsTabs.Items[section] is not TabItem detailTab ||
                detailTab.Header is not string heading ||
                !string.Equals(
                    heading, expectedPolicyDetailSections[section], StringComparison.Ordinal) ||
                detailTab.Content is not ScrollViewer)
            {
                throw new InvalidOperationException(
                    "Policy detail tab header or source-bound content is missing.");
            }

            this.PolicyDetailsTabs.SelectedIndex = section;
            this.PolicyDetailsTabs.UpdateLayout();
            if (this.PolicyDetailsTabs.SelectedIndex != section ||
                this.PolicyDetailsTabs.SelectedContent is not ScrollViewer)
            {
                throw new InvalidOperationException(
                    "Policy detail tab could not be selected and rendered in memory.");
            }
        }

        this.PolicyDetailsTabs.SelectedIndex = 0;
        this.PolicyDetailsTabs.UpdateLayout();
    }

    private void VerifyVisualPolicySplitLayout()
    {
        if (this.PolicySplitLayout.ColumnDefinitions.Count != 3 ||
            this.PolicySplitLayout.RowDefinitions.Count != 3 ||
            Grid.GetRow(this.RowsGrid) != 1 ||
            Grid.GetColumn(this.RowsGrid) != 0 ||
            Grid.GetRow(this.PolicySelectedDetailsPane) != 1 ||
            Grid.GetColumn(this.PolicySelectedDetailsPane) != 2 ||
            this.PolicyEvidenceSummaryStrip.Children.Count != 3 ||
            !this.PolicyComplianceUnknownLabel.Text.Contains(
                "Unknown", StringComparison.Ordinal) ||
            this.ApplyBlockedButton.IsEnabled || this.ResetBlockedButton.IsEnabled)
        {
            throw new InvalidOperationException(
                "Policy Management two-pane source-bound details or safe unknown-state layout failed.");
        }
    }

    private void VerifyVisualAppControlTabs()
    {
        if (this.AppControlEmptyWdacRuleGrid.Columns.Count != 3 ||
            !this.AppControlEmptyWdacRuleGrid.IsReadOnly ||
            this.AppControlEmptyWdacRuleGrid.CanUserAddRows ||
            this.AppControlEmptyWdacRuleGrid.Items.Count != 0 ||
            this.AppControlEmptyWdacRuleGrid.Columns.Any(static c => c.MinWidth < 130))
        {
            throw new InvalidOperationException(
                "The empty WDAC evidence table is unqualified or has collapsed headers.");
        }

        this.AppControlEvidenceTabs.ApplyTemplate();
        if (this.AppControlEvidenceTabs.Template.FindName(
                "AppControlTabContentBorder", this.AppControlEvidenceTabs) is not
                System.Windows.Controls.Border tabsPanel ||
            tabsPanel.Background is not SolidColorBrush actualBackground ||
            this.TryFindResource("Indigo.PanelBackground") is not SolidColorBrush expectedBackground ||
            actualBackground.Color != expectedBackground.Color ||
            this.AppControlEvidenceTabs.Foreground is not SolidColorBrush actualText ||
            this.TryFindResource("Indigo.TextPrimary") is not SolidColorBrush expectedText ||
            actualText.Color != expectedText.Color)
        {
            throw new InvalidOperationException(
                "Application Control tabs do not use the currently selected theme colors.");
        }
    }

    private void RenderVisualPageFrame(
        int theme, int page, List<WpfVisualFrameEvidence> observations, int width, int height, int maximumFrameBytes, string? output)
    {
        this.IndigoNavigation.SelectedIndex = page;
        if (this.IndigoNavigation.SelectedIndex != page ||
            this.ApplyBlockedButton.IsEnabled || this.ResetBlockedButton.IsEnabled)
        {
            throw new InvalidOperationException("Navigation or policy denial contract failed.");
        }

        if (this.Content is not FrameworkElement surface)
        {
            throw new InvalidOperationException("WPF visual root unavailable.");
        }

        surface.Measure(new Size(width, height));
        surface.Arrange(new Rect(0, 0, width, height));
        surface.UpdateLayout();

        this.VerifyVisualReadOnlyAppControlBoundaries(page);

        if (page == 3)
        {
            this.VerifyVisualPolicyTabs();
            this.VerifyVisualPolicySplitLayout();
        }

        if (this.SecurityInspectionActionTray.Children.Count != 9 ||
            !this.SecurityInspectionActionTray.Children.Contains(this.CodeIntegrityCopiedEventButton) ||
            !this.SecurityInspectionActionTray.Children.Contains(this.CodeIntegrityCopiedEventCompareButton) ||
            this.CodeIntegrityCopiedEventButton.IsEnabled != (page == 4) ||
            this.CodeIntegrityCopiedEventCompareButton.IsEnabled != (page == 4) ||
            this.CodeIntegrityCopiedEventCompareButton.Visibility != (page == 4 ? Visibility.Visible : Visibility.Collapsed))
        {
            throw new InvalidOperationException(
                "Copied Code Integrity inspection or comparison actions breached their read-only page boundary.");
        }

        if (page == 4)
        {
            this.VerifyVisualAppControlTabs();
        }

        byte[] png = RenderVisualPng(surface, width, height, maximumFrameBytes);
        RecordVisualFrame(observations, theme, page, png, width, height, output);
    }
}
