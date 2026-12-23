// <copyright file="WdacRuleOptionSourceWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

/// <summary>Read-only copied WDAC Rule/Option XML text with duplicate occurrence visibility.</summary>
internal sealed class WdacRuleOptionSourceWindow : Window
{
    private readonly ReadOnlyWdacXmlCandidate candidate;
    private readonly TextBox search = new();
    private readonly ComboBox filter = new();
    private readonly ListBox entries = new();
    private readonly TextBox detail = new();
    private readonly TextBlock count = new();

    /// <summary>Initializes a new instance of the <see cref="WdacRuleOptionSourceWindow"/> class for inspection of bounded copied WDAC option text.</summary>
    /// <param name="source">Untrusted copied WDAC XML source.</param>
    internal WdacRuleOptionSourceWindow(ReadOnlyWdacXmlCandidate source)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.MayApply || source.SourceIndependentlyVerified || source.EffectiveEnforcementKnown ||
            source.SourceRuleOptions is null || source.SourceRuleOptions.Count > 1024 ||
            source.SourceRuleOptions.Count != source.RuleOptions)
        {
            throw new InvalidOperationException("Copied WDAC Rule/Option records are not policy authority.");
        }

        this.candidate = source;
        this.Title = "WDAC copied Rule/Option source text — read-only";
        DialogDisplayBounds.Apply(this, 1040, 710, 620, 430);
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        this.UseLayoutRounding = true;
        this.SnapsToDevicePixels = true;
        this.SetResourceReference(BackgroundProperty, "Indigo.WindowBackground");

        var root = CreateSourceHeader();
        this.AddSourceFilters(root);
        this.AddSourceBody(root);
        this.filter.SelectedIndex = 0;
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

    /// <summary>Gets Number of source option rows currently shown.</summary>
    internal int VisibleCount => this.entries.Items.Count;

    /// <summary>Gets Current copied option text, if selected.</summary>
    internal string? SelectedCopiedText => (this.entries.SelectedItem as Row)?.Entry.CopiedText;

    /// <summary>Gets Selected row details including explicit unknown effective-state qualifier.</summary>
    internal string VisibleDetails => this.detail.Text;

    /// <summary>Gets Count of repeated copied texts, not confirmed real policy conflicts.</summary>
    internal int RepeatedOccurrenceCount => this.candidate.SourceRuleOptions.Count(x => x.DuplicateInCopiedSource);

    /// <summary>Restrict rows to repeated copied text or first occurrences.</summary>
    /// <param name="text">Bounded read-only source input used for qualification.</param>
    internal void FilterFor(string text) => this.filter.SelectedItem = text;

    /// <summary>Filter copied source text without accessing Windows policies.</summary>
    /// <param name="text">Bounded read-only source input used for qualification.</param>
    internal void SearchFor(string text) => this.search.Text = text;

    private static DockPanel CreateSourceHeader()
    {
        var root = new DockPanel { Margin = new Thickness(16) };
        var title = new TextBlock
        {
            Text = "Copied WDAC Rule/Option source inventory",
            FontSize = 20,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 0, 0, 10),
            TextWrapping = TextWrapping.Wrap,
        };
        title.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextPrimary");
        DockPanel.SetDock(title, Dock.Top);
        root.Children.Add(title);

        var warning = new TextBlock
        {
            Text = "All values are copied XML text only. Unknown or repeated text is not validated, " +
                "resolved, approved or applied. Actual effective policy and conflict outcome remain Unknown.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };
        warning.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        DockPanel.SetDock(warning, Dock.Top);
        root.Children.Add(warning);
        return root;
    }

    private void AddSourceFilters(DockPanel root)
    {
        var filters = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Margin = new Thickness(0, 0, 0, 12),
        };
        this.search.Width = 295;
        this.search.Margin = new Thickness(0, 0, 10, 0);
        AutomationProperties.SetName(this.search, "Search copied WDAC source option text");
        this.search.TextChanged += (_, _) => this.Populate();
        filters.Children.Add(this.search);

        this.filter.Width = 175;
        this.filter.Margin = new Thickness(0, 0, 10, 0);
        AutomationProperties.SetName(this.filter, "Filter copied WDAC rule options for repeated source text");
        foreach (string label in new[] { "All copied options", "First occurrences", "Repeated text" })
        {
            this.filter.Items.Add(label);
        }

        this.filter.SelectionChanged += (_, _) => this.Populate();
        filters.Children.Add(this.filter);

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
            Content = "Close source option preview",
            IsCancel = true,
            HorizontalAlignment = HorizontalAlignment.Right,
            MinWidth = 205,
            Margin = new Thickness(0, 9, 0, 0),
        };
        close.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        close.Click += (_, _) => this.Close();
        DockPanel.SetDock(close, Dock.Bottom);
        root.Children.Add(close);

        var columns = new Grid();
        columns.ColumnDefinitions.Add(new ColumnDefinition
        {
            Width = new GridLength(3, GridUnitType.Star),
            MinWidth = 250,
        });
        columns.ColumnDefinitions.Add(new ColumnDefinition
        {
            Width = new GridLength(2, GridUnitType.Star),
            MinWidth = 260,
        });

        this.entries.DisplayMemberPath = nameof(Row.Display);
        this.entries.Margin = new Thickness(0, 0, 10, 0);
        this.entries.SetValue(VirtualizingPanel.IsVirtualizingProperty, true);
        this.entries.SetValue(VirtualizingPanel.VirtualizationModeProperty, VirtualizationMode.Recycling);
        AutomationProperties.SetName(this.entries, "Copied Rule/Option text records, not Windows policy status");
        this.entries.SelectionChanged += (_, _) => this.UpdateDetails();
        columns.Children.Add(this.entries);

        this.detail.IsReadOnly = true;
        this.detail.TextWrapping = TextWrapping.Wrap;
        this.detail.AcceptsReturn = true;
        this.detail.Padding = new Thickness(11);
        this.detail.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        AutomationProperties.SetName(this.detail, "Selected copied WDAC option and unknown effective policy details");
        Grid.SetColumn(this.detail, 1);
        columns.Children.Add(this.detail);
        root.Children.Add(columns);

        this.Content = root;
    }

    private void Populate()
    {
        string term = this.search.Text.Trim();
        string? selected = this.filter.SelectedItem as string;
        Row[] rows = this.candidate.SourceRuleOptions.Where(x =>
            (term.Length == 0 || x.CopiedText.Contains(term, StringComparison.OrdinalIgnoreCase)) &&
            (selected is null or "All copied options" ||
                (string.Equals(selected, "First occurrences", StringComparison.Ordinal) && !x.DuplicateInCopiedSource) ||
                (string.Equals(selected, "Repeated text", StringComparison.Ordinal) && x.DuplicateInCopiedSource)))
            .Select(x => new Row(x)).ToArray();
        this.entries.ItemsSource = rows;
        this.entries.SelectedItem = rows.FirstOrDefault();
        this.count.Text = rows.Length + " / " + this.candidate.RuleOptions + " copied options";
        this.UpdateDetails();
    }

    private void UpdateDetails()
    {
        if (this.entries.SelectedItem is not Row row)
        {
            this.detail.Text = "No copied Rule/Option text matches these source filters.";
            return;
        }

        WdacRuleOptionSourceEntry r = row.Entry;
        this.detail.Text = "Copied source ordinal: " + r.SourceOrdinal + Environment.NewLine +
            "Copied XML option text: " + r.CopiedText + Environment.NewLine +
            "Repeated source text: " + r.DuplicateInCopiedSource + Environment.NewLine +
            "Policy approval and applicability: Unknown" + Environment.NewLine +
            "Actual effective Windows policy: Unknown" + Environment.NewLine +
            "No policy evaluated, modified or persisted.";
    }

    private sealed record Row(WdacRuleOptionSourceEntry Entry)
    {
        /// <summary>Gets One untrusted source option row.</summary>
        public string Display => "#" + this.Entry.SourceOrdinal + "  " +
            (this.Entry.DuplicateInCopiedSource ? "Repeated: " : string.Empty) + this.Entry.CopiedText;
    }
}
