// <copyright file="App.xaml.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;

/// <summary>Hosts the WPF engineering preview and its explicit self-check entry points.</summary>
internal sealed partial class App
{
    private static readonly System.Text.Json.JsonSerializerOptions VisualProofManifestOptions = new() { WriteIndented = true };

    /// <summary>Loads the embedded catalog and dispatches the requested preview or self-check.</summary>
    /// <param name="e">The WPF startup event and command arguments.</param>
    protected override void OnStartup(StartupEventArgs e)
    {
        ArgumentNullException.ThrowIfNull(e);
        base.OnStartup(e);
        try
        {
            var records = Catalog.LoadEmbedded();
            if (e.Args.SequenceEqual(new[] { "--catalog-self-check" }))
            {
                this.Shutdown(records.Count > 0 ? 0 : 1);
                return;
            }

            if (e.Args.SequenceEqual(new[] { "--recovery-self-check" }))
            {
                var a = new string('a', 64);
                var b = new string('b', 64);
                var journal = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, [new CapturedStep("R001", a, b, StepPhase.Captured)], records).RecordIntent("R001", a);
                var restored = JournalCodec.Decode(JournalCodec.Encode(journal), records);
                this.Shutdown(restored.RequiresReconciliation ? 0 : 1);
                return;
            }

            if (e.Args.SequenceEqual(new[] { "--ui-self-check" }))
            {
                this.RunUiSelfCheck(records);
                return;
            }

            if (e.Args.SequenceEqual(new[] { "--visual-proof-self-check" }) ||
                e.Args.SequenceEqual(new[] { "--visual-proof-export" }))
            {
                this.RunVisualProof(records, string.Equals(e.Args[0], "--visual-proof-export", StringComparison.Ordinal));
                return;
            }

            this.ShutdownMode = ShutdownMode.OnMainWindowClose;
            this.MainWindow = new MainWindow(records);
            this.MainWindow.Show();
        }
        catch (Exception ex) when (ex is System.IO.IOException or System.IO.InvalidDataException or System.Text.Json.JsonException or InvalidOperationException or FormatException or OverflowException or ArgumentException or System.Windows.Markup.XamlParseException)
        {
            if (!e.Args.Contains("--catalog-self-check", StringComparer.Ordinal) && !e.Args.Contains("--recovery-self-check", StringComparer.Ordinal) &&
                !e.Args.Contains("--ui-self-check", StringComparer.Ordinal) && !e.Args.Contains("--visual-proof-self-check", StringComparer.Ordinal) &&
                !e.Args.Contains("--visual-proof-export", StringComparer.Ordinal))
            {
                MessageBox.Show(ex.Message, "Catalog startup failed");
            }

            this.Shutdown(1);
        }
    }

    /// <summary>Checks compact and spacious offline dialog bounds with synthetic work areas.</summary>
    private static void VerifyAdaptiveDialogBounds()
    {
        static bool NearlyEqual(double actual, double expected) => Math.Abs(actual - expected) < 0.000001;

        var small = new Rect(0, 0, 910, 512);
        var help = DialogDisplayBounds.Fit(760, 640, 400, 300, small);
        var guide = DialogDisplayBounds.Fit(1000, 720, 500, 350, small);
        if (!NearlyEqual(help.Width, 760) || !NearlyEqual(help.Height, 480) || !NearlyEqual(guide.Width, 878) ||
            !NearlyEqual(guide.Height, 480) || !NearlyEqual(guide.MinWidth, 500) || !NearlyEqual(guide.MinHeight, 350))
        {
            throw new InvalidOperationException("Compact help dialog sizing contract failed.");
        }

        var tiny = DialogDisplayBounds.Fit(1000, 720, 500, 350, new Rect(0, 0, 580, 320));
        if (!NearlyEqual(tiny.Width, 548) || !NearlyEqual(tiny.Height, 288) || !NearlyEqual(tiny.MinWidth, 500) || !NearlyEqual(tiny.MinHeight, 288))
        {
            throw new InvalidOperationException("Restored minimum-size help dialog contract failed.");
        }

        var spacious = DialogDisplayBounds.Fit(1000, 720, 500, 350, new Rect(0, 0, 1920, 1080));
        if (!NearlyEqual(spacious.Width, 1000) || !NearlyEqual(spacious.Height, 720) ||
            !NearlyEqual(spacious.MinWidth, 500) || !NearlyEqual(spacious.MinHeight, 350))
        {
            throw new InvalidOperationException("Spacious help dialog regression.");
        }
    }

    private void RunUiSelfCheck(IReadOnlyList<CatalogEntry> records)
    {
        this.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        this.VerifyIndigoResources();
        VerifyAdaptiveDialogBounds();

        var window = new MainWindow(records);
        window.CheckPreviewUi();
        if (window.WindowState != WindowState.Maximized || window.ResizeMode != ResizeMode.CanResize || window.MinWidth > 600 || window.MinHeight > 400)
        {
            throw new InvalidOperationException("Maximized and adaptive startup contract failed.");
        }

        window.CheckIndigoNavigationShell();
        window.CheckAppearanceThemes();
        window.Close();
        this.Shutdown(0);
    }

    private void RunVisualProof(IReadOnlyList<CatalogEntry> records, bool export)
    {
        this.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var window = new MainWindow(records);
        try
        {
            WpfVisualProofResult proof = window.CaptureNoninteractiveVisualProof(export);
            if (proof.Frames.Count != 40)
            {
                throw new InvalidOperationException("Incomplete synthetic WPF visual render census.");
            }

            if (proof.ExportRoot is { } folder)
            {
                string manifest = System.Text.Json.JsonSerializer.Serialize(
                    new
                    {
                        status = "NONINTERACTIVE_SYNTHETIC_WPF_40_FRAME_EVIDENCE_ONLY",
                        source = "compiled NativeDotNet WPF MainWindow",
                        themes = 2,
                        pages = 20,
                        physicalDisplayDpiOrAccessibilityQualified = false,
                        privilegedApplyAuthorized = false,
                        frames = proof.Frames,
                    },
                    VisualProofManifestOptions);
                System.IO.File.WriteAllText(
                    System.IO.Path.Combine(folder, "visual_proof_manifest.json"),
                    manifest);
            }
        }
        finally
        {
            window.Close();
        }

        this.Shutdown(0);
    }

    /// <summary>Rejects missing native theme resources or an enabled unqualified action.</summary>
    private void VerifyIndigoResources()
    {
        if (this.TryFindResource("Indigo.WindowBackground") is not System.Windows.Media.SolidColorBrush background ||
            background.Color != System.Windows.Media.Color.FromRgb(0x0D, 0x10, 0x30) ||
            this.TryFindResource("Indigo.NavigationButtonStyle") is not Style ||
            this.TryFindResource("Indigo.PanelStyle") is not Style ||
            this.TryFindResource("Indigo.RoundedButtonBaseStyle") is not Style roundedStyle ||
            this.TryFindResource("Indigo.RoundedNavigationItemStyle") is not Style ||
            this.TryFindResource("Indigo.BlockedActionButtonStyle") is not Style blockedStyle)
        {
            throw new InvalidOperationException("Refined Indigo WPF resource dictionary failed to load.");
        }

        // Verify that the rendered native WPF template, not only a token, has rounded geometry.
        var roundedButton = new System.Windows.Controls.Button { Style = roundedStyle, Content = "Visual audit" };
        roundedButton.ApplyTemplate();
        if (roundedButton.Template.FindName("RoundedChrome", roundedButton) is not System.Windows.Controls.Border chrome ||
            chrome.CornerRadius.TopLeft < 9 ||
            roundedButton.Template.FindName("HoverOverlay", roundedButton) is not System.Windows.Controls.Border ||
            roundedButton.Template.FindName("FocusOutline", roundedButton) is not System.Windows.Controls.Border)
        {
            throw new InvalidOperationException("Rounded button chrome, hover and keyboard focus templates are incomplete.");
        }

        var blockedAction = new System.Windows.Controls.Button { Style = blockedStyle };
        if (blockedAction.IsEnabled)
        {
            throw new InvalidOperationException("Unqualified Indigo action did not remain disabled.");
        }

        // Test actual native WPF templates for both palettes; do not interact with host policies.
        this.VerifyEditableSelectionChrome();
        try
        {
            ThemePalette.SetEnterpriseLight(true);
            this.VerifyEditableSelectionChrome();
        }
        finally
        {
            ThemePalette.SetEnterpriseLight(false);
        }
    }

    /// <summary>Verifies editable and noneditable ComboBox hit geometry in current theme.</summary>
    private void VerifyEditableSelectionChrome()
    {
        if (this.TryFindResource(typeof(System.Windows.Controls.ComboBox)) is not Style selectionStyle)
        {
            throw new InvalidOperationException("Shared WPF selector style is missing.");
        }

        var editable = new System.Windows.Controls.ComboBox
        {
            IsEditable = true,
            Width = 240,
            Height = 40,
            Style = selectionStyle,
            Text = "Synthetic editable input",
        };
        editable.ApplyTemplate();
        editable.Measure(new Size(240, 40));
        editable.Arrange(new Rect(0, 0, 240, 40));
        if (editable.Template.FindName("DropDownToggle", editable) is not
                System.Windows.Controls.Primitives.ToggleButton editToggle ||
            editable.Template.FindName("PART_EditableTextBox", editable) is not
                System.Windows.Controls.TextBox input ||
            input.Visibility != Visibility.Visible ||
            editToggle.HorizontalAlignment != HorizontalAlignment.Right ||
            Math.Abs(editToggle.Width - 36) > 0.00001 ||
            input.IsReadOnly ||
            !editable.IsEnabled)
        {
            throw new InvalidOperationException("Editable ComboBox must retain a live text input and right-aligned arrow.");
        }

        var selector = new System.Windows.Controls.ComboBox
        {
            Width = 240,
            Height = 40,
            Style = selectionStyle,
            IsEditable = false,
        };
        selector.ApplyTemplate();
        selector.Measure(new Size(240, 40));
        selector.Arrange(new Rect(0, 0, 240, 40));
        if (selector.Template.FindName("DropDownToggle", selector) is not
                System.Windows.Controls.Primitives.ToggleButton selectToggle ||
            selectToggle.HorizontalAlignment != HorizontalAlignment.Stretch ||
            !double.IsNaN(selectToggle.Width))
        {
            throw new InvalidOperationException("Noneditable ComboBox must retain its full-width click target.");
        }

        var disabled = new System.Windows.Controls.ComboBox
        {
            IsEnabled = false,
            IsEditable = false,
            Style = selectionStyle,
        };
        disabled.ApplyTemplate();
        if (disabled.IsEnabled)
        {
            throw new InvalidOperationException("Shared selector styling enabled a disabled control.");
        }
    }
}