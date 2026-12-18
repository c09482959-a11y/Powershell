// <copyright file="MainWindow.xaml.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Hardening.Application;
using Hardening.Domain;
using Hardening.Persistence;
using Hardening.Windows;

/// <summary>Hosts the read-only catalog preview, navigation and offline help workflows.</summary>
internal sealed partial class MainWindow
{
    private readonly RuleHelp _help = RuleHelp.LoadEmbedded();
    private readonly IReadOnlyList<CatalogEntry> _records;
    private readonly List<PreviewRow> _rows;
    private readonly ICollectionView _view;
    private readonly int _build = Environment.OSVersion.Version.Build;
    private IReadOnlySet<string>? _navigationIds;
    private CancellationTokenSource? _activeRefresh;
    private bool _updatingPreset;
    private string _presetLabel = "Custom";

    /// <summary>Initializes a new instance of the <see cref="MainWindow"/> class with preview rows and selection and navigation bindings.</summary>
    /// <param name="catalog">The admitted catalog records.</param>
    public MainWindow(IReadOnlyList<CatalogEntry> catalog)
    {
        this._records = catalog;
        this._rows = this._records.Select(r => new PreviewRow(r, this._build)).ToList();
        this._view = CollectionViewSource.GetDefaultView(this._rows);
        this.InitializeComponent();
        this.Closing += (_, _) => this._activeRefresh?.Cancel();
        this.RowsGrid.ItemsSource = this._view;
        this.RowsGrid.SelectionChanged += (_, _) => this.UpdateHelp();
        this.UpdateHelp();
        this.BuildNavigation();
        this.NavigationTree.SelectedItemChanged += (_, _) => this.ApplyNavigation();
        this.PresetBox.SelectionChanged += (_, _) =>
        {
            if (!this._updatingPreset && this.PresetBox.SelectedIndex is >= 0 and <= 2)
            {
                this.SetPreset((Preset)this.PresetBox.SelectedIndex);
            }
        };
        foreach (var row in this._rows)
        {
            row.PropertyChanged += (_, e) =>
            {
                if (string.Equals(e.PropertyName, nameof(PreviewRow.Selected), StringComparison.Ordinal))
                {
                    if (!this._updatingPreset)
                    {
                        this.SetCustom();
                    }

                    this.UpdateStatus();
                }
            };
        }

        this.UpdateStatus();
    }

    /// <summary>Renders mandatory preflight blockers in the read-only preview independently of optional selection cautions.</summary>
    /// <param name="preview">The immutable read-only preview and preflight evidence.</param>
    /// <returns>The visibly labeled read-only dialog contents.</returns>
    internal static string CreatePreviewReport(SelectionPreview preview)
    {
        ArgumentNullException.ThrowIfNull(preview);
        return "Read-only REV008 preview. Managed policy IDs and pending operations are unverified; Apply Hardening and Reset to Windows Defaults remain blocked. Reset is not restoration of previous custom settings." + Environment.NewLine +
            "Exploit XML remains independent. Selected: " + preview.Items.Count.ToString(System.Globalization.CultureInfo.CurrentCulture) + Environment.NewLine + Environment.NewLine +
            "Mandatory preflight blockers:" + Environment.NewLine + string.Join(Environment.NewLine, preview.Blockers) + Environment.NewLine + Environment.NewLine +
            "Selection cautions:" + Environment.NewLine + string.Join(Environment.NewLine, preview.Warnings) + Environment.NewLine + Environment.NewLine +
            string.Join(Environment.NewLine, preview.Items.Select(r => $"{r.Id} {r.Label} [{r.Status}] Current: {r.Current}; Desired: {r.Desired}"));
    }

    // Compiled WPF construction and selection smoke test, without displaying a window or scanning.

    /// <summary>Checks compiled WPF construction and article bindings without showing the window or scanning live policy.</summary>
    internal void CheckPreviewUi()
    {
        static void Require(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }
        }

        Require(this.RefreshButton.IsEnabled && string.Equals(this.RefreshButton.Content as string, "Refresh current", StringComparison.Ordinal), "read-only refresh startup state");
        this.CheckNavigationAndSearch(Require);
        Require(this._rows.TrueForAll(r => !r.Selected), "no startup selection");
        this.RowsGrid.SelectedItem = null;
        Require(!this.MoreInfoLink.IsEnabled, "help no selection disabled");
        this.RowsGrid.SelectedItem = this._rows.Single(r => string.Equals(r.Entry.Id, "A001", StringComparison.Ordinal));
        Require(this.MoreInfoLink.IsEnabled && string.Equals(this.SelectedArticle()?.Id, "A001", StringComparison.Ordinal), "exact selected help identity");
        var articleDialog = new HelpTextWindow("A001", this.SelectedArticle()!.Article);
        articleDialog.Close();
        this.RowsGrid.SelectedItem = this._rows.Single(r => string.Equals(r.Entry.Id, "R236", StringComparison.Ordinal));
        Require(this.MoreInfoLink.IsEnabled && string.Equals(this.SelectedArticle()?.Id, "R236", StringComparison.Ordinal), "final wave article resolves");
        this._view.SortDescriptions.Add(new SortDescription("Entry.Id", ListSortDirection.Descending));
        int checkedRows = 0;
        foreach (var row in this._view.Cast<PreviewRow>().ToArray())
        {
            this.RowsGrid.SelectedItem = row;
            Require(this.MoreInfoLink.IsEnabled && string.Equals(this.SelectedArticle()?.Id, row.Entry.Id, StringComparison.Ordinal), "sorted help identity");
            var popup = this.CreateSelectedHelp(setOwner: false);
            Require(
                popup is not null && string.Equals(popup.Title, row.Entry.Id + " — " + row.Entry.Label, StringComparison.Ordinal) &&
string.Equals(popup.ArticleText, this._help.Find(row.Entry.Id)!.Article, StringComparison.Ordinal) && popup.WindowStartupLocation == WindowStartupLocation.CenterOwner,
                "exact popup binding");
            popup!.Close();
            checkedRows++;
        }

        Require(checkedRows == this._records.Count, "all sorted popup identities");
        foreach (var row in this._rows)
        {
            this.FilterBox.Text = row.Entry.Id;
            Require(this._view.Contains(row), "filtered row present");
            this.RowsGrid.SelectedItem = row;
            Require(this.MoreInfoLink.IsEnabled && string.Equals(this.SelectedArticle()?.Id, row.Entry.Id, StringComparison.Ordinal), "filtered help identity");
        }

        this.FilterBox.Text = string.Empty;
        this._view.SortDescriptions.Clear();
        this.CheckPreviewGuideAndNavigation(Require);
    }

    /// <summary>Reads one independent catalog row using pre-captured policy sources; never mutates host policy.</summary>
    private static (PolicyObservation Policy, RegistryObservation Live) ReadRow(
        CatalogEntry row,
        LocalPolicyReader localPolicy,
        IReadOnlyDictionary<string, PolicyObservation> audit,
        IReadOnlyDictionary<string, PolicyObservation> exportedSecurity)
    {
        if (string.Equals(row.Kind, "Security", StringComparison.Ordinal))
        {
            // Security native state is not interchangeable with recorded exported policy.
            var liveSecurity = SecurityPolicyReader.Observe(row);
            var configured = SecurityExportReader.Supports(row) ? exportedSecurity[row.Id] : liveSecurity;
            return (configured, new RegistryObservation(liveSecurity.Display, liveSecurity.Known));
        }

        var live = RegistryReader.Observe(row);
        PolicyObservation policy = row.Kind switch
        {
            "Audit" => audit[row.Id],
            _ when string.Equals(row.Id, "L003", StringComparison.Ordinal) => HostsObservation.Read(),
            _ when string.Equals(row.Id, "L001", StringComparison.Ordinal) => LocalFeatureReader.ReadSmb(),
            _ when string.Equals(row.Id, "L002", StringComparison.Ordinal) => LocalFeatureReader.ReadNetbios(),
            _ => localPolicy.Observe(row),
        };
        return (policy, live);
    }

    /// <summary>Checks offline guide indexing and navigation against the unmodified 342-rule catalog.</summary>
    /// <param name="require">The validation callback.</param>
    private void CheckPreviewGuideAndNavigation(Action<bool, string> require)
    {
        this.RowsGrid.SelectedItem = null;
        require(!this.MoreInfoLink.IsEnabled && this.CreateSelectedHelp(setOwner: false) is null, "no selection after filtering");
        require(this._rows.TrueForAll(r => !r.Selected), "help preserves pending selection");
        var guide = new GuideWindow(this._help, this._records);
        require(guide.VisibleCount == this._help.Count, "guide index population");
        require(guide.ChapterCount == 13, "guide chapter population");
        guide.SelectChapter(2);
        require(guide.VisibleText.StartsWith("3. Quick start", StringComparison.Ordinal), "guide chapter navigation");
        guide.SearchFor("A001");
        require(guide.VisibleCount == 1, "guide ID search");
        foreach (var row in this._records)
        {
            guide.SearchFor(row.Id);
            guide.SelectExactResult(row.Id);
            require(
                string.Equals(guide.VisibleText, row.Id + " — " + row.Label + Environment.NewLine + Environment.NewLine + this._help.Find(row.Id)!.Article, StringComparison.Ordinal),
                "exact guide search result");
        }

        guide.Close();
        this.RowsGrid.SelectedItem = null;
        require(this.NavigationTree.Items.Count == 1 && this.NavigationTree.Items[0] is TreeViewItem rootNode && rootNode.Items.Count == 14, "reference navigation regions and REV005 cross-index");
        var root = this.NavigationTree.Items[0] as TreeViewItem ?? throw new InvalidOperationException("Missing root navigation item.");
        var first = root.Items[0] as TreeViewItem ?? throw new InvalidOperationException("Missing first navigation item.");
        first.IsSelected = true;
        require(this._view.Cast<PreviewRow>().All(r => string.Equals(CatalogNavigation.Group(r.Entry), "Microsoft Defender", StringComparison.Ordinal)) && this._view.Cast<PreviewRow>().Any(), "navigation filters actual catalog");
        var excluded = root.Items[13] as TreeViewItem ?? throw new InvalidOperationException("Missing nonqualified navigation item.");
        require(excluded.Header is string label && label.StartsWith("Nonqualified and Incompatible Policies (342)", StringComparison.Ordinal), "explicit REV005 cross-index label");
        excluded.IsSelected = true;
        require(this._view.Cast<PreviewRow>().Count() == 342 && this._view.Cast<PreviewRow>().All(row => !row.CanSelect && !row.Selected && this._rows.Contains(row)), "REV005 cross-index reuses all original immutable identities");
        root.IsSelected = true;
        require(this.RowsGrid.Items.Count == 342, "all settings restored");
        var xml = new ExploitXmlWindow();
        require(xml.MutationBlocked, "XML mutation disabled");
        xml.Close();
        require(!this.ApplyBlockedButton.IsEnabled && !this.ResetBlockedButton.IsEnabled, "mutation disabled");
        this.CheckPreviewSelectionAndPreflight(require);
    }

    /// <summary>Checks safe selection, preflight blockers and disabled policy mutation actions.</summary>
    /// <param name="require">The validation callback.</param>
    private void CheckPreviewSelectionAndPreflight(Action<bool, string> require)
    {
        var e = new RoutedEventArgs();
        foreach (var preset in new[] { Preset.Minimum, Preset.Medium, Preset.Maximal })
        {
            this.SetPreset(preset);
            var expectedCount = RuleQualificationRegistry.ForPreset(this._records, preset, this._build).Count;
            require(expectedCount == 0 && this._rows.TrueForAll(r => !r.Selected), "unqualified historical presets never select rows");
            require(this._rows.TrueForAll(r => !r.CanSelect), "REV005 approval evidence pending for all controls");
        }

        this.ClearClick(this, e);
        require(this._rows.TrueForAll(r => !r.Selected), "clear selection");
        this.FilterBox.Text = "R001";
        require(this._view.Cast<PreviewRow>().Any(r => string.Equals(r.Entry.Id, "R001", StringComparison.Ordinal)), "filter contains expected row");
        this.SelectVisibleClick(this, e);
        require(this._rows.TrueForAll(r => !r.Selected), "select visible excludes every unqualified control");
        this.ClearVisibleClick(this, e);
        require(this._rows.TrueForAll(r => !r.Selected), "visible clearing");
        this.FilterBox.Text = string.Empty;
        require(this.RowsGrid.Items.Count == 342, "filter reset");
        var custom = this._rows.First(r => r.Entry.CustomOnly && r.Applicable);
        custom.Selected = true;
        require(!custom.Selected && !custom.CanSelect, "unapproved custom-only selection is denied");
        this.RowsGrid.SelectedItem = custom;
        var customHelp = this.CreateSelectedHelp(setOwner: false);
        require(customHelp is not null && string.Equals(customHelp.ArticleText, this._help.Find(custom.Entry.Id)!.Article, StringComparison.Ordinal), "custom-only popup");
        customHelp!.Close();
        require(!custom.Selected && this.RowsGrid.SelectedItem == custom, "popup inspection does not authorize a custom-only control");
        this.RemoveSelectedClick(this, e);
        require(!custom.Selected, "selected-row removal");
        require(this._rows.TrueForAll(r => !r.Selected), "final selection cleared");
        require(!this.ApplyBlockedButton.IsEnabled && !this.ResetBlockedButton.IsEnabled, "mutation stays disabled");
        var conflicts = SelectionPreview.Build(
            this._records,
            new HashSet<string>(StringComparer.Ordinal) { "R219", "R105" },
            this._build,
            new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal));
        require(conflicts.Blockers.Any(s => s.Contains("FIPS and BitLocker", StringComparison.Ordinal)), "mandatory conflict visible in preview");
        require(conflicts.Blockers.Any(s => s.StartsWith("Managed policy IDs unavailable", StringComparison.Ordinal)), "unqualified managed reset scope visible");
        require(conflicts.Blockers.Any(s => s.Contains("No mutation authorized", StringComparison.Ordinal)), "read-only preview never authorizes writes");
        var visibleReport = CreatePreviewReport(conflicts);
        require(visibleReport.Contains("Mandatory preflight blockers:", StringComparison.Ordinal), "mandatory blockers rendered");
        require(visibleReport.Contains("FIPS and BitLocker", StringComparison.Ordinal), "FIPS conflict rendered");
        require(visibleReport.Contains("Managed policy IDs unavailable", StringComparison.Ordinal), "missing reset scope rendered");
        require(visibleReport.Contains("No mutation authorized", StringComparison.Ordinal), "write-blocker rendered");
        require(!this.ApplyBlockedButton.IsEnabled && !this.ResetBlockedButton.IsEnabled, "preflight never enables writes");
    }

    /// <summary>Checks the compiled search and navigation template bindings before selection exercises.</summary>
    /// <param name="require">The self-check callback that rejects a missing or incorrectly bound control.</param>
    private void CheckNavigationAndSearch(Action<bool, string> require)
    {
        require(this.RowsGrid.Items.Count == 342 && this._rows.Count == 342, "catalog grid population");
        require(string.Equals(this.SearchGlyph.Text, "", StringComparison.Ordinal) && this.FilterHint.Text.Contains("defender", StringComparison.Ordinal), "reference search icon and hint controls");
        var folderTemplate = (DataTemplate)this.FindResource("FolderNavigationHeader");
        var documentTemplate = (DataTemplate)this.FindResource("DocumentNavigationHeader");
        var navigationRoot = this.NavigationTree.Items[0] as TreeViewItem ?? throw new InvalidOperationException("Missing navigation root.");
        require(ReferenceEquals(navigationRoot.HeaderTemplate, folderTemplate), "folder navigation root binding");
        var firstGroup = navigationRoot.Items[0] as TreeViewItem ?? throw new InvalidOperationException("Missing first navigation group.");
        require(ReferenceEquals(firstGroup.HeaderTemplate, folderTemplate), "folder category binding");
        var exploitGroup = navigationRoot.Items[2] as TreeViewItem ?? throw new InvalidOperationException("Missing exploit-protection group.");
        var firstDocument = exploitGroup.Items[0] as TreeViewItem ?? throw new InvalidOperationException("Missing exploit-protection document.");
        require(ReferenceEquals(firstDocument.HeaderTemplate, documentTemplate), "nested document navigation binding");
    }

    private RuleArticle? SelectedArticle() => this._help.Find((this.RowsGrid.SelectedItem as PreviewRow)?.Entry.Id);

    private void UpdateHelp()
    {
        var article = this.SelectedArticle();
        this.ShortDescription.Text = article?.Description ?? (this.RowsGrid.SelectedItem is null ? "Select a setting." : "Rule explanation not yet authored.");
        this.MoreInfoLink.IsEnabled = article is not null;
    }

    private HelpTextWindow? CreateSelectedHelp(bool setOwner = true)
    {
        if (this.RowsGrid.SelectedItem is not PreviewRow row || this.SelectedArticle() is not { } article)
        {
            return null;
        }

        var dialog = new HelpTextWindow(row.Entry.Id + " — " + row.Entry.Label, article.Article);
        if (setOwner)
        {
            dialog.Owner = this;
        }

        return dialog;
    }

    private void MoreInfoClick(object sender, RoutedEventArgs e) => this.CreateSelectedHelp()?.ShowDialog();

    private void HelpClick(object sender, RoutedEventArgs e)
    {
        var dialog = new GuideWindow(this._help, this._records) { Owner = this };
        dialog.ShowDialog();
    }

    private void UpdateStatus() => this.Status.Text = $"{this._presetLabel} | Selected: {this._rows.Count(r => r.Selected)} / {this._rows.Count} | REV008 pending: {this._rows.Count(r => !r.CanSelect)} | New: unknown | Default reset: blocked | Managed IDs: unknown";

    private void SetCustom()
    {
        this._presetLabel = "Custom";
        this._updatingPreset = true;
        try
        {
            this.PresetBox.SelectedIndex = 3;
        }
        finally
        {
            this._updatingPreset = false;
        }
    }

    private void SetPreset(Preset p)
    {
        this._updatingPreset = true;
        try
        {
            var ids = RuleQualificationRegistry.ForPreset(this._records, p, this._build);
            foreach (var row in this._rows)
            {
                row.Selected = ids.Contains(row.Entry.Id);
            }

            this.PresetBox.SelectedIndex = (int)p;
            this._presetLabel = p.ToString();
        }
        finally
        {
            this._updatingPreset = false;
        }

        this.UpdateStatus();
    }

    private TreeViewItem Node(string label, IEnumerable<CatalogEntry> entries, bool document = false)
    {
        var ids = entries.Select(r => r.Id).ToHashSet(StringComparer.Ordinal);
        return new TreeViewItem { Header = $"{label} ({ids.Count})", Tag = ids, HeaderTemplate = (DataTemplate)this.FindResource(document ? "DocumentNavigationHeader" : "FolderNavigationHeader") };
    }

    private void BuildNavigation()
    {
        var root = this.Node("All settings", this._records);
        root.IsExpanded = true;
        this.NavigationTree.Items.Add(root);
        string[] groups = ["Microsoft Defender", "Identity & Credentials", "Exploit Protection", "BitLocker", "Network Security", "Auditing", "Windows Settings", "Application Control", "Printing", "Services", "User Rights", "System Hardening", "CIS Additions"];
        foreach (var group in groups)
        {
            var members = this._records.Where(r => string.Equals(CatalogNavigation.Group(r), group, StringComparison.Ordinal) || (string.Equals(group, "CIS Additions", StringComparison.Ordinal) && r.Page.Contains("CIS", StringComparison.OrdinalIgnoreCase))).ToArray();
            var node = this.Node(group, members);
            root.Items.Add(node);
            if (string.Equals(group, "Exploit Protection", StringComparison.Ordinal))
            {
                node.IsExpanded = true;
                node.Items.Add(this.Node("Exploit Protection - System", members.Where(r => string.Equals(r.Topic, "Exploit protection", StringComparison.Ordinal)), document: true));
                node.Items.Add(this.Node("Exploit Protection - Process", Array.Empty<CatalogEntry>(), document: true));
                node.Items.Add(this.Node("Exploit Protection XML", Array.Empty<CatalogEntry>(), document: true));
                node.Items.Add(this.Node("Font & Mitigation Options", members.Where(r => r.Topic is "Font providers" or "Font mitigation"), document: true));
            }
            else
            {
                foreach (var topic in members.GroupBy(r => r.Topic, StringComparer.Ordinal).OrderBy(g => g.Key, StringComparer.Ordinal))
                {
                    node.Items.Add(this.Node(topic.Key, topic, document: true));
                }
            }
        }

        root.Items.Add(this.Node("Nonqualified and Incompatible Policies", RuleQualificationRegistry.Nonqualified(this._records)));
        root.IsSelected = true;
    }

    private void ApplyNavigation()
    {
        this._navigationIds = (this.NavigationTree.SelectedItem as TreeViewItem)?.Tag as IReadOnlySet<string>;
        this.FilterRows();
    }

    private void CloseClick(object sender, RoutedEventArgs e) => this.Close();

    private void ReportsClick(object sender, RoutedEventArgs e) => this.PreviewClick(sender, e);

    private void SelectVisibleClick(object sender, RoutedEventArgs e)
    {
        foreach (PreviewRow row in this._view)
        {
            if (row.CanSelect && !row.Entry.CustomOnly)
            {
                row.Selected = true;
            }
        }
    }

    private void ClearVisibleClick(object sender, RoutedEventArgs e)
    {
        foreach (PreviewRow row in this._view)
        {
            row.Selected = false;
        }
    }

    private void ClearClick(object sender, RoutedEventArgs e)
    {
        foreach (var row in this._rows)
        {
            row.Selected = false;
        }
    }

    private void PreviewClick(object sender, RoutedEventArgs e)
    {
        var ids = this._rows.Where(r => r.Selected).Select(r => r.Entry.Id).ToHashSet(StringComparer.Ordinal);
        var preview = SelectionPreview.Build(this._records, ids, this._build, this._rows.ToDictionary(r => r.Entry.Id, r => r.Observation, StringComparer.Ordinal));
        var report = CreatePreviewReport(preview);
        var dialog = new Window
        {
            Title = "Staged selection preview",
            Owner = this,
            Width = 850,
            Height = 650,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Content = new TextBox { Text = report, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto },
        };
        dialog.ShowDialog();
    }

    private async void InspectLegacyClick(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = "Inspect a copied legacy state file (read-only)", Filter = "XML files (*.xml)|*.xml", CheckFileExists = true, Multiselect = false };
        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            var header = await Task.Run(
                () =>
                {
                    var read = HandleFileInspection.ReadBounded(dialog.FileName, 8_000_000, requireProtectedAcl: false);
                    using var stream = new MemoryStream(read.Content, writable: false);
                    return LegacyStateInspection.Inspect(stream, this._records);
                },
                CancellationToken.None).ConfigureAwait(true);
            MessageBox.Show(this, string.Create(System.Globalization.CultureInfo.CurrentCulture, $"Schema {header.Schema}; {header.ManagedCount} managed controls; {header.DesiredCount} selected; pending: {header.Pending}.\nMetadata only. File trust, nested values and restoration are not qualified. No changes made."), "Legacy state inspection");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or System.Xml.XmlException or System.Security.SecurityException or Win32Exception or System.Management.ManagementException or System.Runtime.InteropServices.COMException)
        {
            MessageBox.Show(this, "State could not be validated. No changes made.", "Legacy state inspection");
        }
    }

    private void RemoveSelectedClick(object sender, RoutedEventArgs e)
    {
        foreach (var row in this.RowsGrid.SelectedItems.OfType<PreviewRow>())
        {
            row.Selected = false;
        }
    }

    private async void LoadCopiedSelectionClick(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = "Choose copied legacy state (selection only)", Filter = "XML files (*.xml)|*.xml", CheckFileExists = true };
        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            var header = await Task.Run(
                () =>
                {
                    var read = HandleFileInspection.ReadBounded(dialog.FileName, 8_000_000, requireProtectedAcl: false);
                    using var stream = new MemoryStream(read.Content, writable: false);
                    return LegacyStateInspection.Inspect(stream, this._records);
                },
                CancellationToken.None).ConfigureAwait(true);
            if (header.Pending)
            {
                MessageBox.Show(this, "Pending recovery state: selection import blocked.");
                return;
            }

            var selected = header.DesiredIds.ToHashSet(StringComparer.Ordinal);
            if (this._rows.Exists(r => selected.Contains(r.Entry.Id) && !r.CanSelect))
            {
                MessageBox.Show(this, "REV005 independent policy qualification is pending. Saved selection rejected; no changes made.");
                return;
            }

            if (MessageBox.Show(this, $"Replace the preview selection with {selected.Count} copied IDs? No policy or recovery state will be changed.", "Load selection", MessageBoxButton.YesNo) != MessageBoxResult.Yes)
            {
                return;
            }

            foreach (var row in this._rows)
            {
                row.Selected = selected.Contains(row.Entry.Id);
            }

            this.UpdateStatus();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or System.Xml.XmlException or System.Security.SecurityException or Win32Exception or System.Management.ManagementException or System.Runtime.InteropServices.COMException)
        {
            MessageBox.Show(this, "Copied selection invalid or unreadable. No changes made.");
        }
    }

    private void InspectExploitXmlClick(object sender, RoutedEventArgs e)
    {
        var dialog = new ExploitXmlWindow { Owner = this };
        dialog.ShowDialog();
    }

    private async void ReadinessClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button button)
        {
            return;
        }

        button.IsEnabled = false;
        try
        {
            var report = await Task.Run(ReadinessReport.Build, CancellationToken.None).ConfigureAwait(true);
            MessageBox.Show(this, string.Join(Environment.NewLine, report), "Read-only readiness");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or System.Xml.XmlException or System.Security.SecurityException or Win32Exception or System.Management.ManagementException or System.Runtime.InteropServices.COMException)
        {
            MessageBox.Show(this, "Readiness unavailable; no changes made.", "Read-only readiness");
        }
        finally
        {
            button.IsEnabled = true;
        }
    }

    private void FilterChanged(object sender, TextChangedEventArgs e)
    {
        if (this.FilterBox is not null)
        {
            this.FilterRows();
        }
    }

    private void FilterRows()
    {
        var query = this.FilterBox.Text.Trim();
        this._view.Filter = o => o is PreviewRow r && (this._navigationIds is null || this._navigationIds.Contains(r.Entry.Id)) &&
            (r.Entry.Id.Contains(query, StringComparison.OrdinalIgnoreCase) || r.Entry.Label.Contains(query, StringComparison.OrdinalIgnoreCase) || r.Entry.Topic.Contains(query, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Captures read-only source snapshots and bounds cancellable native row probes.</summary>
    /// <param name="cancellationToken">The caller's refresh cancellation signal.</param>
    /// <returns>A complete read-only report; canceled scans do not return partial evidence.</returns>
    private Task<ReadOnlyScanReport> CollectReadOnlyObservationsAsync(CancellationToken cancellationToken)
    {
        return Task.Run(
            async () =>
            {
                cancellationToken.ThrowIfCancellationRequested();
                var localPolicy = new LocalPolicyReader();
                var audit = AuditReportReader.Read(this._records);
                cancellationToken.ThrowIfCancellationRequested();
                var exportedSecurity = SecurityExportReader.Read(this._records);
                cancellationToken.ThrowIfCancellationRequested();
                return await ReadOnlyScanCoordinator.ScanAsync(
                    this._records,
                    (row, token) => Task.Run(
                        () =>
                        {
                            token.ThrowIfCancellationRequested();
                            return ReadRow(row, localPolicy, audit, exportedSecurity);
                        },
                        token),
                    concurrency: 4,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            },
            cancellationToken);
    }

    private async void RefreshClick(object sender, RoutedEventArgs e)
    {
        if (this._activeRefresh is not null)
        {
            await this._activeRefresh.CancelAsync().ConfigureAwait(true);
            this.RefreshButton.IsEnabled = false;
            return;
        }

        using var cancellation = new CancellationTokenSource();
        this._activeRefresh = cancellation;
        this.RefreshButton.Content = "Cancel refresh";
        try
        {
            // All scan data is published to rows only after the complete task succeeds.
            var scan = await this.CollectReadOnlyObservationsAsync(cancellation.Token).ConfigureAwait(true);

            cancellation.Token.ThrowIfCancellationRequested();
            for (int i = 0; i < this._rows.Count; i++)
            {
                this._rows[i].SetLive(scan.Items[i].Live);
                this._rows[i].SetPolicy(scan.Items[i].Policy);
            }

            this.Status.Text = string.Create(
                System.Globalization.CultureInfo.CurrentCulture,
                $"Read-only scan completed at {DateTimeOffset.Now:g}; {scan.LiveKnownCount} known live values. {scan.PolicyKnownCount} known policy/configuration values; enforcement not verified.");
        }
        catch (OperationCanceledException)
        {
            this.Status.Text = "Read-only scan canceled. Previous observations retained.";
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or System.Xml.XmlException or System.Security.SecurityException or Win32Exception or System.Management.ManagementException or System.Runtime.InteropServices.COMException)
        {
            MessageBox.Show(ex.Message, "Read-only scan failed");
        }
        finally
        {
            this._activeRefresh = null;
            this.RefreshButton.Content = "Refresh current";
            this.RefreshButton.IsEnabled = true;
        }
    }
}
