// <copyright file="WdacFileRuleSourceWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

/// <summary>Read-only, searchable copied WDAC SiPolicy file-rule ID inventory, not enforcement.</summary>
internal sealed class WdacFileRuleSourceWindow : Window
{
    private readonly ReadOnlyWdacXmlCandidate candidate;
    private readonly ListBox index = new();
    private readonly TextBox search = new();
    private readonly ComboBox kind = new();
    private readonly TextBox details = new();
    private readonly TextBlock count = new();
    private readonly TextBlock schemaLabel = new();
    private readonly WdacSchemaAssessment? schemaEvidence;
    private readonly Button compareCopied = new();
    private readonly Button signerInventory = new();
    private readonly Button optionInventory = new();

    /// <summary>Initializes a new instance of the <see cref="WdacFileRuleSourceWindow"/> class for bounded WDAC evidence inspection without Windows policy writes.</summary>
    /// <param name="evidence">Bounded read-only source input used for qualification.</param>
    /// <param name="source">Non-authorizing parsed copied WDAC XML source.</param>
    internal WdacFileRuleSourceWindow(
        ReadOnlyWdacXmlCandidate source, WdacSchemaAssessment? evidence = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.MayApply || source.EffectiveEnforcementKnown ||
            source.SourceIndependentlyVerified || source.SourceFileRules.Count > 1024 ||
            source.SourceFileRules.Count != source.AllowRules + source.DenyRules + source.FileAttributes)
        {
            throw new InvalidOperationException("Unqualified WDAC copied-source rules cannot authorize deployment.");
        }

        if (evidence is not null && (evidence.MayApply || evidence.SourceAuthenticated ||
            evidence.EffectivePolicyKnown))
        {
            throw new InvalidOperationException("Schema source evidence cannot authorize policy.");
        }

        this.candidate = source;
        this.schemaEvidence = evidence;
        this.Title = "WDAC file-rule source inventory — read-only";
        DialogDisplayBounds.Apply(this, 1100, 735, 620, 430);
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        this.UseLayoutRounding = true;
        this.SnapsToDevicePixels = true;
        this.SetResourceReference(BackgroundProperty, "Indigo.WindowBackground");

        var layout = this.CreateSourceHeader();
        this.AddSourceFilters(layout);
        this.AddSourceActions(layout);
        this.AddSourceBody(layout);

        this.kind.SelectedIndex = 0;
        this.Populate();
        this.Loaded += (_, _) => this.search.Focus();
        this.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape)
            {
                e.Handled = true;
                this.Close();
            }
        };
    }

    /// <summary>Gets Number of currently visible source records.</summary>
    internal int VisibleCount => this.index.Items.Count;

    /// <summary>Gets Currently selected copied rule ID, if any.</summary>
    internal string? SelectedRuleId => (this.index.SelectedItem as SourceRow)?.Rule.SourceId;

    /// <summary>Gets Untrusted source detail text; never a Windows policy verdict.</summary>
    internal string VisibleDetails => this.details.Text;

    /// <summary>Gets Read-only, non-authorizing schema assessment display for UI qualification.</summary>
    internal string SchemaSummary => this.schemaLabel.Text;

    /// <summary>Applies a copied-source search term to the in-memory index.</summary>
    /// <param name="value">Bounded read-only source input used for qualification.</param>
    internal void SearchFor(string value) => this.search.Text = value;

    /// <summary>Filters the copied source by source rule kind, never by policy applicability.</summary>
    /// <param name="value">Bounded read-only source input used for qualification.</param>
    internal void FilterKind(string value) => this.kind.SelectedItem = value;

    private DockPanel CreateSourceHeader()
    {
        var layout = new DockPanel { Margin = new Thickness(16) };
        var heading = new TextBlock
        {
            Text = "Windows App Control — copied WDAC file-rule IDs",
            FontSize = 20,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 9),
        };
        heading.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextPrimary");
        DockPanel.SetDock(heading, Dock.Top);
        layout.Children.Add(heading);

        var disclaimer = new TextBlock
        {
            Text = "Source-only XML preview. Rule signers, conditions, policy trust, " +
                "safe deployment, local applicability and effective enforcement: Unknown. " +
                "No Windows policy is imported, applied, reset or activated.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };
        disclaimer.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        DockPanel.SetDock(disclaimer, Dock.Top);
        layout.Children.Add(disclaimer);

        this.schemaLabel.Text = this.CreateSchemaSummary();
        this.schemaLabel.TextWrapping = TextWrapping.Wrap;
        this.schemaLabel.Margin = new Thickness(0, 0, 0, 9);
        this.schemaLabel.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        AutomationProperties.SetName(
            this.schemaLabel,
            "Copied WDAC schema validation evidence only; effective policy unknown");
        DockPanel.SetDock(this.schemaLabel, Dock.Top);
        layout.Children.Add(this.schemaLabel);
        return layout;
    }

    private void AddSourceFilters(DockPanel layout)
    {
        var filters = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Margin = new Thickness(0, 0, 0, 12),
        };
        this.search.Width = 300;
        this.search.Margin = new Thickness(0, 0, 9, 0);
        AutomationProperties.SetName(this.search, "Search copied WDAC source file-rule ID or kind");
        this.search.TextChanged += (_, _) => this.Populate();
        filters.Children.Add(this.search);

        this.kind.Width = 140;
        this.kind.Margin = new Thickness(0, 0, 10, 0);
        AutomationProperties.SetName(this.kind, "Filter copied WDAC file rule kind");
        foreach (string value in new[] { "All kinds", "Allow", "Deny", "FileAttrib" })
        {
            this.kind.Items.Add(value);
        }

        this.kind.SelectionChanged += (_, _) => this.Populate();
        filters.Children.Add(this.kind);
        this.count.VerticalAlignment = VerticalAlignment.Center;
        this.count.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextSecondary");
        filters.Children.Add(this.count);
        DockPanel.SetDock(filters, Dock.Top);
        layout.Children.Add(filters);
    }

    private void AddSourceActions(DockPanel layout)
    {
        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0),
        };
        this.compareCopied.Content = "Compare another copied WDAC XML";
        this.compareCopied.MinWidth = 240;
        this.compareCopied.Margin = new Thickness(0, 0, 8, 0);
        this.compareCopied.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(this.compareCopied, "Compare with a second copied WDAC XML source, read only");
        this.compareCopied.Click += (_, _) =>
            UiEventBoundary.Start(
                this.CompareCopiedSourceAsync,
                () => this.details.Text = "Copied source comparison failed; Windows policy unchanged.");
        actions.Children.Add(this.compareCopied);

        this.signerInventory.Content = "Inspect copied signer references";
        this.signerInventory.MinWidth = 205;
        this.signerInventory.Margin = new Thickness(0, 0, 8, 0);
        this.signerInventory.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(this.signerInventory, "Inspect copied signer ID references only, no certificate trust");
        this.signerInventory.Click += (_, _) =>
        {
            var window = new WdacSignerSourceWindow(this.candidate) { Owner = this };
            window.ShowDialog();
        };
        actions.Children.Add(this.signerInventory);

        this.optionInventory.Content = "Inspect copied rule options";
        this.optionInventory.MinWidth = 195;
        this.optionInventory.Margin = new Thickness(0, 0, 8, 0);
        this.optionInventory.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(this.optionInventory, "Inspect copied WDAC rule option text only");
        this.optionInventory.Click += (_, _) =>
        {
            var window = new WdacRuleOptionSourceWindow(this.candidate) { Owner = this };
            window.ShowDialog();
        };
        actions.Children.Add(this.optionInventory);

        var close = new Button
        {
            Content = "Close source preview",
            IsCancel = true,
            MinWidth = 170,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0),
        };
        close.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        close.Click += (_, _) => this.Close();
        actions.Children.Add(close);
        DockPanel.SetDock(actions, Dock.Bottom);
        layout.Children.Add(actions);
    }

    private void AddSourceBody(DockPanel layout)
    {
        var columns = new Grid();
        columns.ColumnDefinitions.Add(new ColumnDefinition
        {
            Width = new GridLength(3, GridUnitType.Star),
            MinWidth = 230,
        });
        columns.ColumnDefinitions.Add(new ColumnDefinition
        {
            Width = new GridLength(2, GridUnitType.Star),
            MinWidth = 255,
        });
        this.index.DisplayMemberPath = nameof(SourceRow.Display);
        this.index.FontSize = 13;
        this.index.Margin = new Thickness(0, 0, 10, 0);
        this.index.SetValue(VirtualizingPanel.IsVirtualizingProperty, true);
        this.index.SetValue(VirtualizingPanel.VirtualizationModeProperty, VirtualizationMode.Recycling);
        AutomationProperties.SetName(this.index, "Copied WDAC file-rule identity index");
        this.index.SelectionChanged += (_, _) => this.UpdateDetails();
        columns.Children.Add(this.index);

        this.details.IsReadOnly = true;
        this.details.TextWrapping = TextWrapping.Wrap;
        this.details.AcceptsReturn = true;
        this.details.Padding = new Thickness(12);
        this.details.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.details.FontSize = 14;
        AutomationProperties.SetName(this.details, "Copied WDAC source rule information and unknown effective state");
        Grid.SetColumn(this.details, 1);
        columns.Children.Add(this.details);
        layout.Children.Add(columns);
        this.Content = layout;
    }

    private async Task CompareCopiedSourceAsync()
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Compare a second copied WDAC SiPolicy XML source (read-only)",
            Filter = "WDAC XML files (*.xml)|*.xml",
            CheckFileExists = true,
            Multiselect = false,
        };
        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        this.compareCopied.IsEnabled = false;
        try
        {
            ReadOnlyWdacXmlCandidate next = await Task.Run(
                () =>
                {
                    var snapshot = HandleFileInspection.ReadBounded(
                        dialog.FileName, 1_000_000, requireProtectedAcl: false);
                    return ReadOnlyWdacXmlPreview.Parse(snapshot.Content);
                },
                CancellationToken.None).ConfigureAwait(true);
            WdacSourceDeltaPreview diff = ReadOnlyWdacSourceDelta.Compare(this.candidate, next);
            var viewer = new WdacSourceDeltaWindow(diff) { Owner = this };
            viewer.ShowDialog();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException
            or ArgumentException or InvalidOperationException or System.Security.SecurityException
            or System.ComponentModel.Win32Exception)
        {
            this.details.Text = "The second copied source was rejected or unavailable. No policy changed.";
        }
        finally
        {
            this.compareCopied.IsEnabled = true;
        }
    }

    private string CreateSchemaSummary()
    {
        if (this.schemaEvidence is not WdacSchemaAssessment result)
        {
            return "Copied WDAC schema check unavailable. Source remains untrusted; no policy authority.";
        }

        string shape = result.SourceConforms ? "matches" : "does not match";
        return "Copied WDAC XML " + shape + " the locally installed XSD. " +
            "Errors: " + result.Errors + "; warnings: " + result.Warnings +
            "; schema SHA-256: " + result.XsdSha256 +
            ". Source remains untrusted. Policy provenance, applicability and enforcement: Unknown.";
    }

    private void Populate()
    {
        string term = this.search.Text.Trim();
        string? category = this.kind.SelectedItem as string;
        string? selected = this.SelectedRuleId;
        SourceRow[] rows = this.candidate.SourceFileRules.Where(x =>
            (term.Length == 0 ||
                x.SourceId.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                x.Kind.Contains(term, StringComparison.OrdinalIgnoreCase)) &&
            (category is null or "All kinds" ||
                string.Equals(category, x.Kind, StringComparison.Ordinal)))
            .Select(x => new SourceRow(x)).ToArray();
        this.index.ItemsSource = rows;
        this.count.Text = rows.Length + " / " + this.candidate.SourceFileRules.Count + " source rules";
        this.index.SelectedItem = rows.FirstOrDefault(x => string.Equals(x.Rule.SourceId, selected, StringComparison.Ordinal)) ??
            rows.FirstOrDefault();
        this.UpdateDetails();
    }

    private void UpdateDetails()
    {
        if (this.index.SelectedItem is not SourceRow row)
        {
            this.details.Text = "No copied WDAC file rules match these filters.";
            return;
        }

        this.details.Text = "Copied file-rule ID: " + row.Rule.SourceId + Environment.NewLine +
            "Source rule kind: " + row.Rule.Kind + Environment.NewLine +
            "Source policy ID: " + (this.candidate.PolicyId ?? "Unavailable") + Environment.NewLine +
            "Source base policy ID: " + (this.candidate.BasePolicyId ?? "Unavailable") + Environment.NewLine +
            "Source version: " + (this.candidate.Version ?? "Unavailable") + Environment.NewLine +
            "Signers: " + this.candidate.Signers + " copied source nodes (not validated)" +
                Environment.NewLine +
            "Actual effective enforcement: Unknown" + Environment.NewLine +
            "Trusted provenance, rule conditions, deployment/rollback: Unknown" + Environment.NewLine +
            "No live Windows policy inspected or changed.";
    }

    private sealed record SourceRow(WdacFileRuleSourceEntry Rule)
    {
        /// <summary>Gets Accessible source row label retaining the XML ID.</summary>
        public string Display => this.Rule.Kind + " — " + this.Rule.SourceId;
    }
}
