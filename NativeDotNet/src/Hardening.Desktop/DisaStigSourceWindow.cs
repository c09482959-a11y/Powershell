// <copyright file="DisaStigSourceWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

/// <summary>Displays copied official-format STIG check/fix instructions without policy access.</summary>
internal sealed class DisaStigSourceWindow : Window
{
    private readonly DisaStigXccdfSnapshot snapshot;
    private readonly SourceRow[] sourceRows;
    private readonly ListBox index = new();
    private readonly TextBox search = new();
    private readonly ComboBox severity = new();
    private readonly ComboBox profile = new();
    private readonly TextBox details = new();
    private readonly TextBlock count = new();

    /// <summary>Initializes a new instance of the <see cref="DisaStigSourceWindow"/> class to inspect copied DISA STIG rules without making policy changes.</summary>
    /// <param name="source">Bounded copied-source snapshot with no policy authorization.</param>
    internal DisaStigSourceWindow(DisaStigXccdfSnapshot source)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.MayApply || source.Rules.Count > 1024 || source.Profiles.Count > 20)
        {
            throw new InvalidOperationException("Copied DISA source cannot grant policy authority.");
        }

        this.snapshot = source;
        this.sourceRows = source.Rules.Select(rule => new SourceRow(rule)).ToArray();
        this.Title = "Copied DISA Windows 11 STIG — read-only";
        DialogDisplayBounds.Apply(this, 1100, 750, 610, 430);
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        this.UseLayoutRounding = true;
        this.SnapsToDevicePixels = true;
        this.SetResourceReference(BackgroundProperty, "Indigo.WindowBackground");

        var panel = CreateSourceHeader();
        this.AddSourceFilters(panel, source);
        this.AddSourceBody(panel);
        this.severity.SelectedIndex = 0;
        this.profile.SelectedIndex = 0;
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

    /// <summary>Gets the count of matching copied-source rules.</summary>
    internal int VisibleCount => this.index.Items.Count;

    /// <summary>Gets the selected source-only V identifier.</summary>
    internal string? SelectedSourceId => (this.index.SelectedItem as SourceRow)?.Rule.VulnerabilityId;

    /// <summary>Gets the source details displayed in the read-only text pane.</summary>
    internal string VisibleDetails => this.details.Text;

    /// <summary>Sets a source search term for independent compiled UI verification.</summary>
    /// <param name="term">Bounded read-only source input used for qualification.</param>
    internal void SearchFor(string term) => this.search.Text = term;

    /// <summary>Sets a source-only severity for independent compiled UI verification.</summary>
    /// <param name="value">Bounded read-only source input used for qualification.</param>
    internal void FilterSeverity(string value) => this.severity.SelectedItem = value;

    /// <summary>Sets a source profile for independent compiled UI verification.</summary>
    /// <param name="value">Bounded read-only source input used for qualification.</param>
    internal void FilterProfile(string value) => this.profile.SelectedItem = value;

    private static DockPanel CreateSourceHeader()
    {
        var panel = new DockPanel { Margin = new Thickness(16) };
        var heading = new TextBlock
        {
            Text = "Copied DISA STIG source — not compliance or enforcement",
            FontSize = 20,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 8),
        };
        heading.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextPrimary");
        DockPanel.SetDock(heading, Dock.Top);
        panel.Children.Add(heading);

        var warning = new TextBlock
        {
            Text = "Read-only copied XCCDF; authenticity, local applicability, policy mappings, real " +
                "security compliance and safe Windows-default resets remain UNQUALIFIED. " +
                "No policy settings are imported, activated, applied or reset.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 12),
        };
        warning.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        DockPanel.SetDock(warning, Dock.Top);
        panel.Children.Add(warning);
        return panel;
    }

    private void AddSourceFilters(DockPanel panel, DisaStigXccdfSnapshot source)
    {
        var filters = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Margin = new Thickness(0, 0, 0, 12),
        };
        this.search.MinWidth = 155;
        this.search.Width = 270;
        this.search.VerticalContentAlignment = VerticalAlignment.Center;
        this.search.Margin = new Thickness(0, 0, 9, 0);
        AutomationProperties.SetName(this.search, "Find STIG source rule ID, title, version or CCI");
        this.search.TextChanged += (_, _) => this.Populate();
        filters.Children.Add(this.search);

        this.severity.Width = 105;
        this.severity.Margin = new Thickness(0, 0, 9, 0);
        AutomationProperties.SetName(this.severity, "Filter source severity");
        foreach (string value in new[] { "All", "High", "Medium", "Low" })
        {
            this.severity.Items.Add(value);
        }

        this.severity.SelectionChanged += (_, _) => this.Populate();
        filters.Children.Add(this.severity);

        this.profile.Width = 175;
        this.profile.Margin = new Thickness(0, 0, 9, 0);
        AutomationProperties.SetName(this.profile, "Filter original DISA source profile");
        this.profile.Items.Add("All source profiles");
        foreach (DisaStigSourceProfile item in source.Profiles)
        {
            this.profile.Items.Add(item.Id);
        }

        this.profile.SelectionChanged += (_, _) => this.Populate();
        filters.Children.Add(this.profile);
        this.count.VerticalAlignment = VerticalAlignment.Center;
        this.count.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextSecondary");
        filters.Children.Add(this.count);
        DockPanel.SetDock(filters, Dock.Top);
        panel.Children.Add(filters);
    }

    private void AddSourceBody(DockPanel panel)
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
        panel.Children.Add(close);

        var body = new Grid();
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star), MinWidth = 205 });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star), MinWidth = 255 });
        this.index.DisplayMemberPath = nameof(SourceRow.Display);
        this.index.Margin = new Thickness(0, 0, 8, 0);
        this.index.FontSize = 14;
        this.index.SetValue(VirtualizingPanel.IsVirtualizingProperty, true);
        this.index.SetValue(VirtualizingPanel.VirtualizationModeProperty, VirtualizationMode.Recycling);
        AutomationProperties.SetName(this.index, "Copied STIG source rule index");
        this.index.SelectionChanged += (_, _) => this.UpdateDetails();
        body.Children.Add(this.index);

        this.details.IsReadOnly = true;
        this.details.TextWrapping = TextWrapping.Wrap;
        this.details.AcceptsReturn = true;
        this.details.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.details.Padding = new Thickness(12);
        this.details.FontSize = 14;
        AutomationProperties.SetName(this.details, "Original source check, fix and rule details");
        Grid.SetColumn(this.details, 1);
        body.Children.Add(this.details);
        panel.Children.Add(body);
        this.Content = panel;
    }

    private void Populate()
    {
        string term = this.search.Text.Trim();
        string? severityChoice = this.severity.SelectedItem as string;
        string? profileChoice = this.profile.SelectedItem as string;
        DisaStigSourceProfile? selection = this.snapshot.Profiles.FirstOrDefault(
            p => string.Equals(p.Id, profileChoice, StringComparison.Ordinal));
        string? previous = this.SelectedSourceId;
        SourceRow[] matches = this.sourceRows.Where(row =>
            (term.Length == 0 ||
             row.Display.Contains(term, StringComparison.OrdinalIgnoreCase) ||
             row.Rule.Version.Contains(term, StringComparison.OrdinalIgnoreCase) ||
             row.Rule.CciIdentifiers.Any(id => id.Contains(term, StringComparison.OrdinalIgnoreCase))) &&
            (severityChoice is null or "All" ||
             string.Equals(row.Rule.Severity, severityChoice, StringComparison.OrdinalIgnoreCase)) &&
            (selection is null ||
             selection.SelectedVulnerabilityIds.Contains(row.Rule.VulnerabilityId, StringComparer.Ordinal))).ToArray();
        this.index.ItemsSource = matches;
        this.count.Text = matches.Length + " / " + this.sourceRows.Length + " source rules";
        this.index.SelectedItem = matches.FirstOrDefault(x => string.Equals(x.Rule.VulnerabilityId, previous, StringComparison.Ordinal)) ??
            matches.FirstOrDefault();
        this.UpdateDetails();
    }

    private void UpdateDetails()
    {
        if (this.index.SelectedItem is not SourceRow item)
        {
            this.details.Text = "No source rules match these filters.";
            return;
        }

        DisaStigSourceRule rule = item.Rule;
        this.details.Text =
            rule.VulnerabilityId + " — " + rule.Title + Environment.NewLine +
            "Original SV: " + rule.RuleId + Environment.NewLine +
            "Version: " + rule.Version + "; severity: " + rule.Severity + Environment.NewLine +
            "SRG: " + rule.SourceGroupTitle + Environment.NewLine +
            "CCI: " + string.Join(", ", rule.CciIdentifiers) + Environment.NewLine +
            "Check reference (not followed): " + rule.CheckReferenceHref +
                " / " + rule.CheckReferenceName + Environment.NewLine +
            "Fix reference: " + rule.FixReferenceId + Environment.NewLine +
            "Local applicability, effective state, approved mapping and safe reset: UNKNOWN" +
            Environment.NewLine + Environment.NewLine +
            "Original source discussion:" + Environment.NewLine + rule.SourceDescription +
            Environment.NewLine + Environment.NewLine +
            "Original source check:" + Environment.NewLine + rule.CheckText +
            Environment.NewLine + Environment.NewLine +
            "Original source fix:" + Environment.NewLine + rule.FixText;
    }

    private sealed record SourceRow(DisaStigSourceRule Rule)
    {
        /// <summary>Gets the source index label including identity, severity and title.</summary>
        public string Display => this.Rule.VulnerabilityId + " [" + this.Rule.Severity + "] " + this.Rule.Title;
    }
}
