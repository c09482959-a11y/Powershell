// <copyright file="MicrosoftGpoSourceInventoryWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

/// <summary>Bounded copied Microsoft GPO Registry.pol or GptTmpl.inf inventory, never host policy.</summary>
internal sealed class MicrosoftGpoSourceInventoryWindow : Window
{
    private const int MaxSourceRows = 8192;
    private readonly Row[] sourceRows;
    private readonly TextBox search = new();
    private readonly ComboBox disposition = new();
    private readonly ListBox entries = new();
    private readonly TextBox details = new();
    private readonly TextBlock count = new();

    private MicrosoftGpoSourceInventoryWindow(string kind, Row[] rows)
    {
        this.sourceRows = rows;
        this.Title = "Inspect copied Microsoft " + kind + " source — read-only";
        DialogDisplayBounds.Apply(this, 1100, 760, 630, 460);
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        this.UseLayoutRounding = true;
        this.SnapsToDevicePixels = true;
        this.SetResourceReference(BackgroundProperty, "Indigo.WindowBackground");

        var root = CreateSourceHeader(kind);
        this.AddSourceFilters(root, rows);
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

    /// <summary>Gets Visible copied source records only.</summary>
    internal int VisibleCount => this.entries.Items.Count;

    /// <summary>Gets Details must keep policy authority unknown.</summary>
    internal string VisibleDetails => this.details.Text;

    /// <summary>Displays bounded copied Computer/User Registry.pol source only.</summary>
    /// <param name="source">Bounded read-only source input used for qualification.</param>
    /// <returns>A read-only registry source inventory window.</returns>
    internal static MicrosoftGpoSourceInventoryWindow FromRegistry(MicrosoftGpoRegistryPreview source)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.MayApply || source.SourceIndependentlyVerified || source.Records is null ||
            source.Records.Count is < 1 or > MaxSourceRows)
        {
            throw new InvalidOperationException("Unqualified Microsoft GPO registry inventory.");
        }

        Row[] rows = source.Records.Select((r, i) =>
        {
            if (r is null || r.Scope is not ("Computer" or "User") ||
                r.RegistryKey is null || r.ValueName is null || r.SourceValue is null ||
                r.Disposition is null)
            {
                throw new InvalidDataException("Malformed copied Microsoft registry inventory.");
            }

            return new Row(
                i,
                r.Scope + ": " + r.RegistryKey + "\\" + r.ValueName,
                "Type " + r.RegistryType,
                r.SourceValue,
                r.LocalId,
                r.Disposition);
        }).ToArray();
        return new MicrosoftGpoSourceInventoryWindow("Registry.pol", rows);
    }

    /// <summary>Displays copied Microsoft security INF assignments and opaque service tuples only.</summary>
    /// <param name="source">Bounded read-only source input used for qualification.</param>
    /// <returns>A read-only security INF source inventory window.</returns>
    internal static MicrosoftGpoSourceInventoryWindow FromSecurityInf(MicrosoftGpoSecurityInfPreview source)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.MayApply || source.SourceIndependentlyVerified || source.Records is null ||
            source.Records.Count is < 1 or > MaxSourceRows)
        {
            throw new InvalidOperationException("Unqualified Microsoft security INF inventory.");
        }

        Row[] rows = source.Records.Select((r, i) =>
        {
            if (r is null || r.Section is null || r.Name is null || r.Value is null ||
                r.RecordKind is null || r.Disposition is null)
            {
                throw new InvalidDataException("Malformed copied Microsoft security INF inventory.");
            }

            return new Row(
                i,
                "[" + r.Section + "] " + r.Name,
                r.RecordKind,
                r.Value,
                r.LocalId,
                r.Disposition);
        }).ToArray();
        return new MicrosoftGpoSourceInventoryWindow("GptTmpl.inf", rows);
    }

    /// <summary>Search only the copied source records.</summary>
    /// <param name="term">Bounded read-only source input used for qualification.</param>
    internal void SearchFor(string term) => this.search.Text = term;

    /// <summary>Filter by source candidate disposition.</summary>
    /// <param name="state">Bounded read-only source input used for qualification.</param>
    internal void FilterDisposition(string state) => this.disposition.SelectedItem = state;

    private static string Limit(string value, int limit) =>
        value.Length <= limit ? value : value[..limit] + " [display truncated]";

    private static DockPanel CreateSourceHeader(string kind)
    {
        var root = new DockPanel { Margin = new Thickness(16) };
        var header = new TextBlock
        {
            Text = "Microsoft baseline copied " + kind + " source inventory",
            FontSize = 20,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };
        header.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextPrimary");
        DockPanel.SetDock(header, Dock.Top);
        root.Children.Add(header);

        var warning = new TextBlock
        {
            Text = "Copied source only. Catalog IDs are tentative candidates, not authorized mappings. " +
                "Source provenance, installed settings, effective compliance, permitted Apply/Reset and " +
                "service actions: Unknown. Nothing is applied, persisted or executed.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };
        warning.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        DockPanel.SetDock(warning, Dock.Top);
        root.Children.Add(warning);
        return root;
    }

    private void AddSourceFilters(DockPanel root, Row[] rows)
    {
        var filters = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Margin = new Thickness(0, 0, 0, 10),
        };
        this.search.Width = 275;
        this.search.Margin = new Thickness(0, 0, 10, 0);
        AutomationProperties.SetName(this.search, "Search copied Microsoft GPO source identities or values");
        this.search.TextChanged += (_, _) => this.Populate();
        filters.Children.Add(this.search);

        this.disposition.Width = 182;
        this.disposition.Margin = new Thickness(0, 0, 10, 0);
        AutomationProperties.SetName(this.disposition, "Filter copied Microsoft GPO candidate disposition");
        this.disposition.Items.Add("All candidates");
        foreach (string kindName in rows.Select(x => x.Disposition).Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal))
        {
            this.disposition.Items.Add(kindName);
        }

        this.disposition.SelectionChanged += (_, _) => this.Populate();
        filters.Children.Add(this.disposition);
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
            Content = "Close source inventory",
            IsCancel = true,
            MinWidth = 185,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0),
        };
        close.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        close.Click += (_, _) => this.Close();
        DockPanel.SetDock(close, Dock.Bottom);
        root.Children.Add(close);

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star), MinWidth = 245 });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star), MinWidth = 255 });
        this.entries.DisplayMemberPath = nameof(Row.Display);
        this.entries.Margin = new Thickness(0, 0, 10, 0);
        this.entries.SetValue(VirtualizingPanel.IsVirtualizingProperty, true);
        this.entries.SetValue(VirtualizingPanel.VirtualizationModeProperty, VirtualizationMode.Recycling);
        AutomationProperties.SetName(this.entries, "Copied Microsoft GPO source records; not live Windows compliance");
        this.entries.SelectionChanged += (_, _) => this.ShowDetails();
        grid.Children.Add(this.entries);

        this.details.IsReadOnly = true;
        this.details.TextWrapping = TextWrapping.Wrap;
        this.details.AcceptsReturn = true;
        this.details.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.details.Padding = new Thickness(10);
        AutomationProperties.SetName(this.details, "Unapproved copied source details; unknown effective policy");
        Grid.SetColumn(this.details, 1);
        grid.Children.Add(this.details);
        root.Children.Add(grid);
        this.Content = root;
    }

    private void Populate()
    {
        string text = this.search.Text.Trim();
        string? state = this.disposition.SelectedItem as string;
        int? prior = (this.entries.SelectedItem as Row)?.Index;
        Row[] found = this.sourceRows.Where(r =>
            (text.Length == 0 || r.Identity.Contains(text, StringComparison.OrdinalIgnoreCase) ||
                r.Kind.Contains(text, StringComparison.OrdinalIgnoreCase) ||
                r.Value.Contains(text, StringComparison.OrdinalIgnoreCase) ||
                r.Disposition.Contains(text, StringComparison.OrdinalIgnoreCase) ||
                (r.LocalId?.Contains(text, StringComparison.OrdinalIgnoreCase) ?? false)) &&
            (state is null or "All candidates" || string.Equals(state, r.Disposition, StringComparison.Ordinal))).ToArray();
        this.entries.ItemsSource = found;
        this.count.Text = found.Length + " / " + this.sourceRows.Length + " source records";
        this.entries.SelectedItem = found.FirstOrDefault(r => r.Index == prior) ?? found.FirstOrDefault();
        this.ShowDetails();
    }

    private void ShowDetails()
    {
        if (this.entries.SelectedItem is not Row row)
        {
            this.details.Text = "No copied source records match these filters.";
            return;
        }

        this.details.Text = "Copied source identity: " + Limit(row.Identity, 2500) +
            Environment.NewLine + "Source record kind: " + row.Kind +
            Environment.NewLine + "Source value: " + Limit(row.Value, 3500) +
            Environment.NewLine + "Tentative local catalog ID: " + (row.LocalId ?? "Unmapped") +
            Environment.NewLine + "Source disposition: " + row.Disposition +
            Environment.NewLine + "Installed host policy and compliance: Unknown" +
            Environment.NewLine + "Source authenticity and rule application authority: Unknown" +
            Environment.NewLine + "No Windows policy was read from the host or modified.";
    }

    private sealed record Row(
        int Index, string Identity, string Kind, string Value, string? LocalId, string Disposition)
    {
        public string Display => this.Disposition + ": " +
            Limit(this.Identity.Replace('\r', ' ').Replace('\n', ' '), 220);
    }
}
