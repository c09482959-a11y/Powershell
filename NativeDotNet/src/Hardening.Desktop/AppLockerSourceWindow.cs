// <copyright file="AppLockerSourceWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

/// <summary>Searchable native WPF browser for individual copied AppLocker XML rules only.</summary>
internal sealed class AppLockerSourceWindow : Window
{
    private readonly AppLockerXmlPreview preview;
    private readonly ListBox index = new();
    private readonly TextBox search = new();
    private readonly ComboBox category = new();
    private readonly ComboBox action = new();
    private readonly TextBox details = new();
    private readonly TextBlock count = new();

    /// <summary>Initializes a new instance of the <see cref="AppLockerSourceWindow"/> class for non-authorizing inspection of copied AppLocker rules.</summary>
    /// <param name="candidate">Bounded copied XML evidence, never actual enforcement.</param>
    internal AppLockerSourceWindow(AppLockerXmlPreview candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        if (candidate.MayApply || candidate.EffectiveEnforcementKnown ||
            candidate.SourceIndependentlyVerified || candidate.SourceRules.Count > 1024 ||
            candidate.SourceRules.Count != candidate.Collections.Sum(
                c => c.AllowRuleCount + c.DenyRuleCount))
        {
            throw new InvalidOperationException("Unqualified AppLocker policy source cannot grant authority.");
        }

        this.preview = candidate;
        this.Title = "Copied AppLocker Rules — read-only";
        DialogDisplayBounds.Apply(this, 1120, 750, 630, 440);
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        this.UseLayoutRounding = true;
        this.SnapsToDevicePixels = true;
        this.SetResourceReference(BackgroundProperty, "Indigo.WindowBackground");

        var root = CreateSourceHeader();
        this.AddSourceFilters(root, candidate);
        this.AddSourceBody(root);
        this.category.SelectedIndex = 0;
        this.action.SelectedIndex = 0;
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

    /// <summary>Gets Visible number of bounded copied rule identities.</summary>
    internal int VisibleCount => this.index.Items.Count;

    /// <summary>Gets Selected copied GUID or null when no source rule matches.</summary>
    internal string? SelectedRuleId => (this.index.SelectedItem as Row)?.Rule.RuleId;

    /// <summary>Gets Visible copied evidence details, never a compliance verdict.</summary>
    internal string VisibleDetails => this.details.Text;

    /// <summary>Sets a copied-source filter for compiled WPF qualification.</summary>
    /// <param name="value">Bounded read-only source input used for qualification.</param>
    internal void SearchFor(string value) => this.search.Text = value;

    /// <summary>Sets a copied-source category filter for compiled WPF qualification.</summary>
    /// <param name="value">Bounded read-only source input used for qualification.</param>
    internal void FilterCategory(string value) => this.category.SelectedItem = value;

    /// <summary>Sets the Allow/Deny source-action filter for compiled WPF qualification.</summary>
    /// <param name="value">Bounded read-only source input used for qualification.</param>
    internal void FilterAction(string value) => this.action.SelectedItem = value;

    private static DockPanel CreateSourceHeader()
    {
        var root = new DockPanel { Margin = new Thickness(16) };
        var heading = new TextBlock
        {
            Text = "AppLocker — copied XML rule inventory",
            FontSize = 20,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };
        heading.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextPrimary");
        DockPanel.SetDock(heading, Dock.Top);
        root.Children.Add(heading);

        var warning = new TextBlock
        {
            Text = "This is copied-source evidence, not installed AppLocker policy. " +
                "Authenticity, effective enforcement, conflict resolution and safe deployment: Unknown. " +
                "No rules can be applied, imported, activated or reset from this window.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };
        warning.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        DockPanel.SetDock(warning, Dock.Top);
        root.Children.Add(warning);
        return root;
    }

    private void AddSourceFilters(DockPanel root, AppLockerXmlPreview candidate)
    {
        var filters = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Margin = new Thickness(0, 0, 0, 12),
        };
        this.search.Width = 280;
        this.search.Margin = new Thickness(0, 0, 8, 0);
        AutomationProperties.SetName(this.search, "Search copied AppLocker rule GUID, type, action or category");
        this.search.TextChanged += (_, _) => this.Populate();
        filters.Children.Add(this.search);

        this.category.Width = 155;
        this.category.Margin = new Thickness(0, 0, 8, 0);
        AutomationProperties.SetName(this.category, "Filter copied AppLocker rule category");
        this.category.Items.Add("All categories");
        foreach (string kind in candidate.Collections.Select(x => x.Type).Distinct(StringComparer.Ordinal))
        {
            this.category.Items.Add(kind);
        }

        this.category.SelectionChanged += (_, _) => this.Populate();
        filters.Children.Add(this.category);

        this.action.Width = 120;
        this.action.Margin = new Thickness(0, 0, 8, 0);
        AutomationProperties.SetName(this.action, "Filter copied AppLocker requested Allow or Deny action");
        foreach (string value in new[] { "All actions", "Allow", "Deny" })
        {
            this.action.Items.Add(value);
        }

        this.action.SelectionChanged += (_, _) => this.Populate();
        filters.Children.Add(this.action);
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
            Content = "Close source preview",
            IsCancel = true,
            MinWidth = 170,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0),
        };
        close.Click += (_, _) => this.Close();
        DockPanel.SetDock(close, Dock.Bottom);
        root.Children.Add(close);

        var body = new Grid();
        body.ColumnDefinitions.Add(new ColumnDefinition
        {
            Width = new GridLength(3, GridUnitType.Star),
            MinWidth = 245,
        });
        body.ColumnDefinitions.Add(new ColumnDefinition
        {
            Width = new GridLength(2, GridUnitType.Star),
            MinWidth = 280,
        });
        this.index.DisplayMemberPath = nameof(Row.Display);
        this.index.FontSize = 13;
        this.index.Margin = new Thickness(0, 0, 10, 0);
        this.index.SetValue(VirtualizingPanel.IsVirtualizingProperty, true);
        this.index.SetValue(VirtualizingPanel.VirtualizationModeProperty, VirtualizationMode.Recycling);
        AutomationProperties.SetName(this.index, "Copied AppLocker XML rule identity index");
        this.index.SelectionChanged += (_, _) => this.UpdateDetails();
        body.Children.Add(this.index);

        this.details.IsReadOnly = true;
        this.details.TextWrapping = TextWrapping.Wrap;
        this.details.AcceptsReturn = true;
        this.details.Padding = new Thickness(12);
        this.details.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.details.FontSize = 14;
        AutomationProperties.SetName(this.details, "Copied AppLocker rule identity, collection, kind, action and unknown effective state");
        Grid.SetColumn(this.details, 1);
        body.Children.Add(this.details);
        root.Children.Add(body);
        this.Content = root;
    }

    private void Populate()
    {
        string term = this.search.Text.Trim();
        string? categoryFilter = this.category.SelectedItem as string;
        string? actionFilter = this.action.SelectedItem as string;
        string? prior = this.SelectedRuleId;
        Row[] rows = this.preview.SourceRules.Where(rule =>
            (term.Length == 0 ||
                rule.RuleId.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                rule.RuleKind.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                rule.CollectionType.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                rule.RequestedAction.Contains(term, StringComparison.OrdinalIgnoreCase)) &&
            (categoryFilter is null or "All categories" ||
                string.Equals(categoryFilter, rule.CollectionType, StringComparison.Ordinal)) &&
            (actionFilter is null or "All actions" ||
                string.Equals(actionFilter, rule.RequestedAction, StringComparison.Ordinal)))
            .Select(rule => new Row(rule)).ToArray();
        this.index.ItemsSource = rows;
        this.count.Text = rows.Length + " / " + this.preview.SourceRules.Count + " source rules";
        this.index.SelectedItem = rows.FirstOrDefault(x => string.Equals(x.Rule.RuleId, prior, StringComparison.Ordinal)) ??
            rows.FirstOrDefault();
        this.UpdateDetails();
    }

    private void UpdateDetails()
    {
        if (this.index.SelectedItem is not Row row)
        {
            this.details.Text = "No copied AppLocker source rules match these filters.";
            return;
        }

        AppLockerXmlRuleSourceEntry rule = row.Rule;
        AppLockerXmlCollectionPreview? collection = this.preview.Collections.FirstOrDefault(
            x => string.Equals(x.Type, rule.CollectionType, StringComparison.Ordinal));
        this.details.Text = "Copied rule GUID: " + rule.RuleId + Environment.NewLine +
            "Source collection: " + rule.CollectionType + Environment.NewLine +
            "Source requested mode: " + (collection?.RequestedMode ?? "Unknown") + Environment.NewLine +
            "Copied rule kind: " + rule.RuleKind + Environment.NewLine +
            "Source requested action: " + rule.RequestedAction + Environment.NewLine +
            "Actual effective enforcement: Unknown" + Environment.NewLine +
            "Local applicability, trusted source, safe Apply and Reset: Unknown" + Environment.NewLine +
            "Source extensions unreviewed: " + (collection?.UnreviewedExtensions ?? 0) +
            Environment.NewLine + "No installed AppLocker policy is inspected or modified.";
    }

    private sealed record Row(AppLockerXmlRuleSourceEntry Rule)
    {
        /// <summary>Gets Compact accessible copied-rule search index.</summary>
        public string Display => this.Rule.CollectionType + " [" + this.Rule.RequestedAction + "] " +
            this.Rule.RuleKind + " — " + this.Rule.RuleId;
    }
}
