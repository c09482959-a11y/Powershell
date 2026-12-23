// <copyright file="WdacSignerSourceWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

/// <summary>Read-only copied WDAC signer IDs and source reference occurrences, not cryptographic trust.</summary>
internal sealed class WdacSignerSourceWindow : Window
{
    private readonly ReadOnlyWdacXmlCandidate source;
    private readonly TextBox search = new();
    private readonly ComboBox status = new();
    private readonly ListBox entries = new();
    private readonly TextBox details = new();
    private readonly TextBlock count = new();

    /// <summary>Initializes a new instance of the <see cref="WdacSignerSourceWindow"/> class to display read-only copied WDAC signer references.</summary>
    /// <param name="candidate">Bounded, copied, untrusted WDAC source.</param>
    internal WdacSignerSourceWindow(ReadOnlyWdacXmlCandidate candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        if (candidate.MayApply || candidate.SourceIndependentlyVerified ||
            candidate.EffectiveEnforcementKnown ||
            candidate.SourceSignerDefinitions is null || candidate.SourceSignerReferences is null ||
            candidate.SourceSignerDefinitions.Count > 1024 || candidate.SourceSignerReferences.Count > 1024)
        {
            throw new InvalidOperationException("Unqualified WDAC signer source cannot authorize policy changes.");
        }

        this.source = candidate;
        this.Title = "WDAC signer-source ID and reference occurrences — read-only";
        DialogDisplayBounds.Apply(this, 1090, 735, 625, 430);
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        this.UseLayoutRounding = true;
        this.SnapsToDevicePixels = true;
        this.SetResourceReference(BackgroundProperty, "Indigo.WindowBackground");

        var root = CreateSourceHeader();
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

    /// <summary>Gets Current list count.</summary>
    internal int VisibleCount => this.entries.Items.Count;

    /// <summary>Gets Number of copied reference occurrences with no matching definition ID.</summary>
    internal int UnresolvedCount => this.source.SourceSignerReferences.Count(x => !x.HasCopiedDefinition);

    /// <summary>Gets Selected signer-source ID, if any.</summary>
    internal string? SelectedSourceId => (this.entries.SelectedItem as SourceRow)?.SourceId;

    /// <summary>Gets Selected row details without any effective-policy claims.</summary>
    internal string VisibleDetails => this.details.Text;

    /// <summary>Applies an in-memory status filter.</summary>
    /// <param name="value">Bounded read-only source input used for qualification.</param>
    internal void FilterStatus(string value) => this.status.SelectedItem = value;

    /// <summary>Applies a copied-source search.</summary>
    /// <param name="value">Bounded read-only source input used for qualification.</param>
    internal void SearchFor(string value) => this.search.Text = value;

    private static DockPanel CreateSourceHeader()
    {
        var root = new DockPanel { Margin = new Thickness(16) };
        var heading = new TextBlock
        {
            Text = "Copied WDAC signer source identities and references",
            FontSize = 20,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 8),
        };
        heading.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextPrimary");
        DockPanel.SetDock(heading, Dock.Top);
        root.Children.Add(heading);

        var caution = new TextBlock
        {
            Text = "Copied signer definitions and SignerId attributes are source evidence only. " +
                "Definition matches do not authenticate certificates or establish Allowed/Denied policy. " +
                "Unknown references remain unresolved. No Windows policy is read or modified.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };
        caution.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        DockPanel.SetDock(caution, Dock.Top);
        root.Children.Add(caution);
        return root;
    }

    private void AddSourceFilters(DockPanel root)
    {
        var filters = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
        this.search.Width = 280;
        this.search.Margin = new Thickness(0, 0, 9, 0);
        AutomationProperties.SetName(this.search, "Search copied signer source ID or XML element name");
        this.search.TextChanged += (_, _) => this.Populate();
        filters.Children.Add(this.search);

        this.status.Width = 175;
        this.status.Margin = new Thickness(0, 0, 8, 0);
        foreach (string text in new[] { "All source rows", "Definitions", "Referenced", "Unresolved" })
        {
            this.status.Items.Add(text);
        }

        AutomationProperties.SetName(this.status, "Filter copied signer source and unresolved references");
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
            Content = "Close signer-source preview",
            IsCancel = true,
            MinWidth = 195,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0),
        };
        close.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        close.Click += (_, _) => this.Close();
        DockPanel.SetDock(close, Dock.Bottom);
        root.Children.Add(close);

        var columns = new Grid();
        columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star), MinWidth = 240 });
        columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star), MinWidth = 260 });
        this.entries.DisplayMemberPath = nameof(SourceRow.Display);
        this.entries.Margin = new Thickness(0, 0, 10, 0);
        this.entries.SetValue(VirtualizingPanel.IsVirtualizingProperty, true);
        this.entries.SetValue(VirtualizingPanel.VirtualizationModeProperty, VirtualizationMode.Recycling);
        AutomationProperties.SetName(this.entries, "Copied signer definitions and reference occurrences");
        this.entries.SelectionChanged += (_, _) => this.UpdateDetails();
        columns.Children.Add(this.entries);

        this.details.IsReadOnly = true;
        this.details.TextWrapping = TextWrapping.Wrap;
        this.details.AcceptsReturn = true;
        this.details.Padding = new Thickness(11);
        this.details.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        AutomationProperties.SetName(this.details, "Copied signer source identity and unknown trust details");
        Grid.SetColumn(this.details, 1);
        columns.Children.Add(this.details);
        root.Children.Add(columns);
        this.Content = root;
    }

    private void Populate()
    {
        IEnumerable<SourceRow> definitions = this.source.SourceSignerDefinitions.Select(
            x => new SourceRow("Definition", x.SourceId, "Signer", true));
        IEnumerable<SourceRow> references = this.source.SourceSignerReferences.Select(
            x => new SourceRow(
                x.HasCopiedDefinition ? "Referenced" : "Unresolved",
                x.SignerSourceId,
                x.SourceElementName,
                x.HasCopiedDefinition));
        string term = this.search.Text.Trim();
        string? selectedStatus = this.status.SelectedItem as string;
        SourceRow[] rows = definitions.Concat(references).Where(x =>
            (term.Length == 0 || x.SourceId.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                x.SourceElement.Contains(term, StringComparison.OrdinalIgnoreCase)) &&
            (selectedStatus is null or "All source rows" ||
                (string.Equals(selectedStatus, "Definitions", StringComparison.Ordinal) && string.Equals(x.Status, "Definition", StringComparison.Ordinal)) ||
                (string.Equals(selectedStatus, "Referenced", StringComparison.Ordinal) && string.Equals(x.Status, "Referenced", StringComparison.Ordinal)) ||
                (string.Equals(selectedStatus, "Unresolved", StringComparison.Ordinal) && string.Equals(x.Status, "Unresolved", StringComparison.Ordinal))))
            .ToArray();
        this.entries.ItemsSource = rows;
        this.count.Text = rows.Length + " / " +
            (this.source.SourceSignerDefinitions.Count + this.source.SourceSignerReferences.Count) +
            " copied rows";
        this.entries.SelectedItem = rows.FirstOrDefault();
        this.UpdateDetails();
    }

    private void UpdateDetails()
    {
        if (this.entries.SelectedItem is not SourceRow row)
        {
            this.details.Text = "No copied signer-source records match these filters.";
            return;
        }

        this.details.Text = "Copied source ID: " + row.SourceId + Environment.NewLine +
            "Source XML element: " + row.SourceElement + Environment.NewLine +
            "Source row: " + row.Status + Environment.NewLine +
            "Matching copied definition ID: " + (row.HasCopiedDefinition ? "Present (untrusted)" : "Unresolved") +
                Environment.NewLine +
            "Certificate validity and signer chain: Unknown" + Environment.NewLine +
            "Allowed/Denied applicability and effective enforcement: Unknown" + Environment.NewLine +
            "No local Windows policies or certificates were inspected or changed.";
    }

    private sealed record SourceRow(string Status, string SourceId, string SourceElement, bool HasCopiedDefinition)
    {
        /// <summary>Gets Source-only label preserving IDs and XML node identity.</summary>
        public string Display => this.Status + ": " + this.SourceId + "  [" + this.SourceElement + "]";
    }
}
