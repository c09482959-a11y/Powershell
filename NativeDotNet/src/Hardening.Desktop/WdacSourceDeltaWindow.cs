// <copyright file="WdacSourceDeltaWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

/// <summary>Searchable copied WDAC source comparison, never trusted host-enforcement evidence.</summary>
internal sealed class WdacSourceDeltaWindow : Window
{
    private readonly WdacSourceDeltaPreview comparison;
    private readonly TextBox search = new();
    private readonly ComboBox status = new();
    private readonly ListBox rows = new();
    private readonly TextBox details = new();
    private readonly TextBlock count = new();

    /// <summary>Initializes a new instance of the <see cref="WdacSourceDeltaWindow"/> class to inspect a copied-source-only WDAC delta without applying policy.</summary>
    /// <param name="source">Already validated, bounded, non-authorizing source comparison.</param>
    internal WdacSourceDeltaWindow(WdacSourceDeltaPreview source)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.MayApply || source.SourceIndependentlyVerified || source.EffectiveEnforcementKnown ||
            source.RuleSemanticsFullyCompared || source.Rows is null || source.Rows.Count > 2048)
        {
            throw new InvalidOperationException("WDAC source comparison cannot grant Windows policy authority.");
        }

        this.comparison = source;
        this.Title = "Compare copied WDAC XML sources — read-only";
        DialogDisplayBounds.Apply(this, 1110, 740, 630, 440);
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        this.UseLayoutRounding = true;
        this.SnapsToDevicePixels = true;
        this.SetResourceReference(BackgroundProperty, "Indigo.WindowBackground");

        var root = CreateSourceHeader(source);
        this.AddSourceFilters(root);
        this.AddSourceBody(root);
        this.status.SelectedIndex = 0;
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

    /// <summary>Gets Currently visible copied-source differences.</summary>
    internal int VisibleCount => this.rows.Items.Count;

    /// <summary>Gets Selected copied-source rule ID, if any.</summary>
    internal string? SelectedRuleId => (this.rows.SelectedItem as Row)?.Value.RuleId;

    /// <summary>Gets Displayed source-only details, not an effective-policy verdict.</summary>
    internal string VisibleDetails => this.details.Text;

    /// <summary>Filters copied-source comparison rows by identifier or value.</summary>
    /// <param name="term">Bounded read-only source input used for qualification.</param>
    internal void SearchFor(string term) => this.search.Text = term;

    /// <summary>Filters source IDs by Added, Removed, KindChanged, SourceXmlChanged or SameSourceKind.</summary>
    /// <param name="value">Bounded read-only source input used for qualification.</param>
    internal void FilterDisposition(string value) => this.status.SelectedItem = value;

    private static DockPanel CreateSourceHeader(WdacSourceDeltaPreview source)
    {
        var root = new DockPanel { Margin = new Thickness(16) };
        var heading = new TextBlock
        {
            Text = "WDAC copied-source file rule differences",
            FontSize = 20,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 9),
        };
        heading.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextPrimary");
        DockPanel.SetDock(heading, Dock.Top);
        root.Children.Add(heading);

        var warning = new TextBlock
        {
            Text = "Copied rule IDs, kinds and lexical XML fingerprints are compared, not effective rule semantics. " +
                "Signers, rule conditions, source authenticity, policy merge and installed enforcement: Unknown. " +
                "Nothing is applied or persisted.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 8),
        };
        warning.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        DockPanel.SetDock(warning, Dock.Top);
        root.Children.Add(warning);

        var metadata = new TextBlock
        {
            Text = "Copied PolicyID changed: " + source.PolicyIdChanged +
                "   BasePolicyID changed: " + source.BasePolicyIdChanged +
                "   VersionEx changed: " + source.VersionChanged,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };
        metadata.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextSecondary");
        DockPanel.SetDock(metadata, Dock.Top);
        root.Children.Add(metadata);
        return root;
    }

    private void AddSourceFilters(DockPanel root)
    {
        var filters = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 10) };
        this.search.Width = 290;
        this.search.Margin = new Thickness(0, 0, 9, 0);
        AutomationProperties.SetName(this.search, "Search copied WDAC source rule delta IDs and kinds");
        this.search.TextChanged += (_, _) => this.Populate();
        filters.Children.Add(this.search);
        this.status.Width = 170;
        this.status.Margin = new Thickness(0, 0, 10, 0);
        AutomationProperties.SetName(this.status, "Filter copied WDAC source changes");
        foreach (string value in new[] { "All differences", "Added", "Removed", "KindChanged", "SourceXmlChanged", "SameSourceKind" })
        {
            this.status.Items.Add(value);
        }

        this.status.SelectionChanged += (_, _) => this.Populate();
        filters.Children.Add(this.status);
        this.count.VerticalAlignment = VerticalAlignment.Center;
        this.count.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextSecondary");
        filters.Children.Add(this.count);
        DockPanel.SetDock(filters, Dock.Top);
        root.Children.Add(filters);
    }

    private void AddSourceBody(DockPanel root)
    {
        var close = new Button
        {
            Content = "Close comparison",
            IsCancel = true,
            MinWidth = 155,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 9, 0, 0),
        };
        close.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        close.Click += (_, _) => this.Close();
        DockPanel.SetDock(close, Dock.Bottom);
        root.Children.Add(close);

        var columns = new Grid();
        columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star), MinWidth = 245 });
        columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star), MinWidth = 270 });
        this.rows.DisplayMemberPath = nameof(Row.Display);
        this.rows.Margin = new Thickness(0, 0, 10, 0);
        this.rows.SetValue(VirtualizingPanel.IsVirtualizingProperty, true);
        this.rows.SetValue(VirtualizingPanel.VirtualizationModeProperty, VirtualizationMode.Recycling);
        AutomationProperties.SetName(this.rows, "Copied WDAC source differences, not Windows policy state");
        this.rows.SelectionChanged += (_, _) => this.ShowDetails();
        columns.Children.Add(this.rows);

        this.details.IsReadOnly = true;
        this.details.TextWrapping = TextWrapping.Wrap;
        this.details.AcceptsReturn = true;
        this.details.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.details.Padding = new Thickness(11);
        AutomationProperties.SetName(this.details, "Selected copied WDAC source difference and unknown deployment status");
        Grid.SetColumn(this.details, 1);
        columns.Children.Add(this.details);
        root.Children.Add(columns);
        this.Content = root;
    }

    private void Populate()
    {
        string term = this.search.Text.Trim();
        string? selected = this.SelectedRuleId;
        string? state = this.status.SelectedItem as string;
        Row[] visible = this.comparison.Rows.Where(x =>
            (term.Length == 0 || x.RuleId.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                (x.PreviousKind?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (x.NextKind?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false) ||
                x.Disposition.Contains(term, StringComparison.OrdinalIgnoreCase)) &&
            (state is null or "All differences" || string.Equals(state, x.Disposition, StringComparison.Ordinal)))
            .Select(x => new Row(x)).ToArray();
        this.rows.ItemsSource = visible;
        this.count.Text = visible.Length + " / " + this.comparison.Rows.Count + " source rows";
        this.rows.SelectedItem = visible.FirstOrDefault(x => string.Equals(x.Value.RuleId, selected, StringComparison.Ordinal)) ??
            visible.FirstOrDefault();
        this.ShowDetails();
    }

    private void ShowDetails()
    {
        if (this.rows.SelectedItem is not Row row)
        {
            this.details.Text = "No copied source rules match these filters.";
            return;
        }

        WdacSourceDeltaRow r = row.Value;
        this.details.Text = "Copied file-rule ID: " + r.RuleId + Environment.NewLine +
            "Previous copied source kind: " + (r.PreviousKind ?? "Absent") + Environment.NewLine +
            "Next copied source kind: " + (r.NextKind ?? "Absent") + Environment.NewLine +
            "Source-only change type: " + r.Disposition + Environment.NewLine +
            "Copied XML fingerprint difference is lexical, not semantic equivalence." + Environment.NewLine +
            "Signer conditions and effective Windows policy: Unknown" + Environment.NewLine +
            "Source provenance and application authority: Unknown" + Environment.NewLine +
            "No Windows security policy was read, applied, reset or changed.";
    }

    private sealed record Row(WdacSourceDeltaRow Value)
    {
        /// <summary>Gets Compact copied source-change label.</summary>
        public string Display => this.Value.Disposition + ": " + this.Value.RuleId +
            "   [" + (this.Value.PreviousKind ?? "—") + " → " + (this.Value.NextKind ?? "—") + "]";
    }
}
