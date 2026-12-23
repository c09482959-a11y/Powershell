// <copyright file="MicrosoftAuditSourceDeltaWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

/// <summary>Searchable, non-authorizing comparison of two copied Microsoft audit CSV files.</summary>
internal sealed class MicrosoftAuditSourceDeltaWindow : Window
{
    private readonly MicrosoftGpoAuditDeltaPreview comparison;
    private readonly TextBox search = new();
    private readonly ComboBox disposition = new();
    private readonly ListBox rows = new();
    private readonly TextBox details = new();
    private readonly TextBlock count = new();

    /// <summary>Initializes a new instance of the <see cref="MicrosoftAuditSourceDeltaWindow"/> class for read-only source comparisons without deployment.</summary>
    /// <param name="candidate">Bounded read-only source input used for qualification.</param>
    internal MicrosoftAuditSourceDeltaWindow(MicrosoftGpoAuditDeltaPreview candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        if (candidate.MayApply || candidate.SourceIndependentlyVerified ||
            candidate.EffectiveComplianceKnown || candidate.Rows is null ||
            candidate.Rows.Count is < 1 or > 2048 ||
            candidate.Rows.Any(x => x is null || x.SubcategoryId == Guid.Empty ||
                x.Disposition is not ("AddedInNext" or "RemovedInNext" or
                    "ChangedValue" or "LabelChanged" or "SameValue") ||
                (x.PreviousSetting is not null && x.PreviousSetting is not ("0" or "1" or "2" or "3")) ||
                (x.NextSetting is not null && x.NextSetting is not ("0" or "1" or "2" or "3"))))
        {
            throw new InvalidOperationException("Microsoft audit source comparison is not policy authority.");
        }

        this.comparison = candidate;
        this.Title = "Compare copied Microsoft audit CSV sources — read-only";
        DialogDisplayBounds.Apply(this, 1090, 735, 625, 430);
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        this.UseLayoutRounding = true;
        this.SnapsToDevicePixels = true;
        this.SetResourceReference(BackgroundProperty, "Indigo.WindowBackground");

        var root = CreateSourceHeader();
        this.AddSourceFilters(root);
        this.AddSourceBody(root);
        this.disposition.SelectedIndex = 0;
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

    /// <summary>Gets Number of copied source differences visible after filters.</summary>
    internal int VisibleCount => this.rows.Items.Count;

    /// <summary>Gets Selected copied audit GUID; never an applied-policy identity.</summary>
    internal Guid? SelectedSubcategoryId => (this.rows.SelectedItem as Row)?.Value.SubcategoryId;

    /// <summary>Gets Details of selected copied source row including unknown compliance disclaimer.</summary>
    internal string VisibleDetails => this.details.Text;

    /// <summary>Search GUIDs, source dispositions, and copied numeric values.</summary>
    /// <param name="term">Bounded read-only source input used for qualification.</param>
    internal void SearchFor(string term) => this.search.Text = term;

    /// <summary>Restrict view to one of the source delta dispositions.</summary>
    /// <param name="name">Bounded read-only source input used for qualification.</param>
    internal void FilterDisposition(string name) => this.disposition.SelectedItem = name;

    private static DockPanel CreateSourceHeader()
    {
        var root = new DockPanel { Margin = new Thickness(16) };
        var title = new TextBlock
        {
            Text = "Microsoft baseline audit CSV — copied-source differences",
            FontSize = 20,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };
        title.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextPrimary");
        DockPanel.SetDock(title, Dock.Top);
        root.Children.Add(title);

        var warning = new TextBlock
        {
            Text = "Two copied audit CSV sources only; not official source authentication, installed " +
                "Windows audit policy, compliance, baseline admission or an approved remediation. " +
                "No policies are read from the host, installed, changed or reset.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 12),
        };
        warning.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        DockPanel.SetDock(warning, Dock.Top);
        root.Children.Add(warning);
        return root;
    }

    private void AddSourceFilters(DockPanel root)
    {
        var controls = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Margin = new Thickness(0, 0, 0, 10),
        };
        this.search.Width = 275;
        this.search.Margin = new Thickness(0, 0, 10, 0);
        AutomationProperties.SetName(this.search, "Search copied audit subcategory GUIDs and dispositions");
        this.search.TextChanged += (_, _) => this.Populate();
        controls.Children.Add(this.search);

        this.disposition.Width = 175;
        this.disposition.Margin = new Thickness(0, 0, 10, 0);
        AutomationProperties.SetName(this.disposition, "Filter Microsoft copied audit source differences");
        foreach (string name in new[]
        {
            "All source differences", "AddedInNext", "RemovedInNext",
            "ChangedValue", "LabelChanged", "SameValue",
        })
        {
            this.disposition.Items.Add(name);
        }

        this.disposition.SelectionChanged += (_, _) => this.Populate();
        controls.Children.Add(this.disposition);
        this.count.VerticalAlignment = VerticalAlignment.Center;
        this.count.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextSecondary");
        controls.Children.Add(this.count);
        DockPanel.SetDock(controls, Dock.Top);
        root.Children.Add(controls);
    }

    private void AddSourceBody(DockPanel root)
    {
        var close = new Button
        {
            Content = "Close source comparison",
            IsCancel = true,
            MinWidth = 200,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0),
        };
        close.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        close.Click += (_, _) => this.Close();
        DockPanel.SetDock(close, Dock.Bottom);
        root.Children.Add(close);

        var columns = new Grid();
        columns.ColumnDefinitions.Add(new ColumnDefinition
        {
            Width = new GridLength(3, GridUnitType.Star),
            MinWidth = 235,
        });
        columns.ColumnDefinitions.Add(new ColumnDefinition
        {
            Width = new GridLength(2, GridUnitType.Star),
            MinWidth = 255,
        });
        this.rows.DisplayMemberPath = nameof(Row.Display);
        this.rows.Margin = new Thickness(0, 0, 10, 0);
        this.rows.SetValue(VirtualizingPanel.IsVirtualizingProperty, true);
        this.rows.SetValue(VirtualizingPanel.VirtualizationModeProperty, VirtualizationMode.Recycling);
        AutomationProperties.SetName(this.rows, "Copied Microsoft baseline audit source differences");
        this.rows.SelectionChanged += (_, _) => this.ShowDetails();
        columns.Children.Add(this.rows);

        this.details.IsReadOnly = true;
        this.details.TextWrapping = TextWrapping.Wrap;
        this.details.AcceptsReturn = true;
        this.details.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.details.Padding = new Thickness(10);
        AutomationProperties.SetName(
            this.details,
            "Selected copied audit difference; effective Windows compliance remains unknown");
        Grid.SetColumn(this.details, 1);
        columns.Children.Add(this.details);
        root.Children.Add(columns);

        this.Content = root;
    }

    private void Populate()
    {
        string term = this.search.Text.Trim();
        Guid? selected = this.SelectedSubcategoryId;
        string? kind = this.disposition.SelectedItem as string;
        Row[] visible = this.comparison.Rows
            .Where(x =>
                (term.Length == 0 ||
                    x.SubcategoryId.ToString("D").Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    x.Disposition.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    (x.PreviousSetting?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false) ||
                    (x.NextSetting?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)) &&
                (kind is null or "All source differences" || string.Equals(kind, x.Disposition, StringComparison.Ordinal)))
            .Select(x => new Row(x))
            .ToArray();
        this.rows.ItemsSource = visible;
        this.count.Text = visible.Length + " / " + this.comparison.Rows.Count + " source rows";
        this.rows.SelectedItem = visible.FirstOrDefault(x => x.Value.SubcategoryId == selected) ??
            visible.FirstOrDefault();
        this.ShowDetails();
    }

    private void ShowDetails()
    {
        if (this.rows.SelectedItem is not Row row)
        {
            this.details.Text = "No copied audit source rows match these filters.";
            return;
        }

        MicrosoftGpoAuditDeltaRow value = row.Value;
        this.details.Text = "Audit subcategory GUID: " + value.SubcategoryId.ToString("D") +
            Environment.NewLine + "Source comparison: " + value.Disposition +
            Environment.NewLine + "Previous source setting: " + (value.PreviousSetting ?? "Absent") +
            Environment.NewLine + "Next source setting: " + (value.NextSetting ?? "Absent") +
            Environment.NewLine + "Effective host audit compliance: Unknown" +
            Environment.NewLine + "Copied source provenance and approved mapping: Unknown" +
            Environment.NewLine + "No Windows policies were inspected, applied, reset or changed.";
    }

    private sealed record Row(MicrosoftGpoAuditDeltaRow Value)
    {
        public string Display => this.Value.Disposition + "  " + this.Value.SubcategoryId.ToString("D") +
            "  [" + (this.Value.PreviousSetting ?? "—") + " → " + (this.Value.NextSetting ?? "—") + "]";
    }
}
