// <copyright file="ApplicationSettingsDraftWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;

/// <summary>Native nonprivileged application settings preview; no disk or policy modifications.</summary>
internal sealed class ApplicationSettingsDraftWindow : Window
{
    private static readonly string[] Categories =
    [
        "General", "Appearance", "Behavior", "Assessment/Execution",
        "Security", "Baseline Sources", "Reporting", "Notifications",
        "Storage", "Integrations", "Advanced", "About", "Help",
    ];

    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    private readonly ApplicationPreferencePreview initial;
    private readonly IReadOnlyList<CatalogEntry> reportCatalog;
    private readonly ListBox categories = new();
    private readonly ComboBox themes;
    private readonly ComboBox density;
    private readonly ComboBox concurrency;
    private readonly ComboBox reportFormat;
    private readonly Button exportCatalogReport = new();
    private readonly TextBox timeout = new();
    private readonly CheckBox reducedMotion = new();
    private readonly CheckBox showTooltips = new();
    private readonly CheckBox startMaximized = new();
    private readonly CheckBox rememberLastPage = new();
    private readonly TextBlock status = new();
    private readonly StackPanel storagePanel = new();
    private readonly StackPanel aboutPanel = new();
    private readonly StackPanel helpPanel = new();
    private readonly StackPanel securityPanel = new();
    private readonly StackPanel baselinePanel = new();
    private readonly StackPanel notificationsPanel = new();
    private readonly StackPanel integrationsPanel = new();
    private readonly TextBox integrationsResult = new();
    private readonly Button integrationsRefresh = new();
    private readonly TextBox notificationsResult = new();
    private readonly Button notificationsInspect = new();
    private readonly TextBox baselineResult = new();
    private readonly Button baselineRefresh = new();
    private readonly TextBox securityResult = new();
    private readonly Button securityObserve = new();
    private readonly TextBox helpGuide = new();
    private readonly Button helpRefresh = new();
    private readonly TextBlock aboutResult = new();
    private readonly Button aboutRefresh = new();
    private readonly TextBlock storageResult = new();
    private readonly Button storageReview = new();
    private readonly Button cryptoReview = new();
    private readonly TextBlock cryptoResult = new();
    private readonly TextBox preview = new();
    private readonly TextBox importDraft = new();
    private readonly StackPanel draftControls = new();
    private readonly StackPanel appearanceDraft = new();
    private readonly StackPanel behaviorDraft = new();
    private readonly StackPanel assessmentDraft = new();
    private readonly StackPanel reportingDraft = new();
    private readonly StackPanel exchangeDraft = new();
    private readonly TextBlock categoryExplanation = new();
    private readonly StackPanel inventoryPanel = new();
    private readonly ListView inventoryRows = new();
    private readonly TextBox inventorySearch = new();
    private readonly TextBlock inventoryCount = new();
    private IReadOnlyList<ReadOnlyAssessmentReportRow> visibleInventory = [];

    /// <summary>Initializes a new instance of the <see cref="ApplicationSettingsDraftWindow"/> class with 13 source-bound Settings categories and an in-memory editor.</summary>
    /// <param name="initial">The initial argument supplied to ApplicationSettingsDraftWindow for bounded native qualification.</param>
    /// <param name="reportCatalog">The reportCatalog argument supplied to ApplicationSettingsDraftWindow for bounded native qualification.</param>
    internal ApplicationSettingsDraftWindow(
        ApplicationPreferencePreview initial,
        IReadOnlyList<CatalogEntry>? reportCatalog = null)
    {
        ApplicationPreferencePreviewCodec.RequireValid(initial);
        this.initial = initial;
        this.reportCatalog = reportCatalog ?? Array.Empty<CatalogEntry>();
        this.FontFamily = new FontFamily("Segoe UI");
        this.FontSize = 13;
        this.Title = "Application Settings — session preview, not Windows policy";
        DialogDisplayBounds.Apply(this, 1100, 780, 630, 440);
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        this.SetResourceReference(BackgroundProperty, "Indigo.WindowBackground");
        this.UseLayoutRounding = true;
        this.SnapsToDevicePixels = true;

        this.themes = Choice("Session theme", ["Refined Indigo", "Enterprise Light"], initial.Theme);
        this.density = Choice("Draft density", ["Comfortable", "Compact"], initial.Density);
        this.concurrency = Choice(
            "Read-only assessment concurrency draft (not engineering workers)",
            ["1", "2", "3", "4"],
            initial.MaxParallelAssessments.ToString(CultureInfo.InvariantCulture));
        this.reportFormat = Choice("Unactivated report format preference", ["HTML", "CSV"], initial.ReportFormat);
        this.ConfigurePreferenceInputs(initial);
        var root = CreateSettingsHeader();
        this.AddSettingsActions(root);
        var columns = this.CreateSettingsColumns();
        var editor = new StackPanel();
        editor.Children.Add(this.draftControls);
        this.storagePanel.Visibility = Visibility.Collapsed;
        this.ConfigureStoragePreflight(editor);
        this.ConfigureAboutReview(editor);
        this.ConfigureHelpReview(editor);
        this.ConfigureSecurityReview(editor);
        this.ConfigureBaselineSourcesReview(editor);
        this.ConfigureNotificationsReview(editor);
        this.ConfigureIntegrationsReview(editor);
        this.ConfigureDraftPagesAndReportPreview();
        this.ConfigureDraftExchangeAndNavigation();
        this.ConfigureSourceBoundCatalogInventory(editor);
        this.ConfigureEditorStatusAndPreview(editor);
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = editor };
        Grid.SetColumn(scroll, 1);
        columns.Children.Add(scroll);
        root.Children.Add(columns);
        this.Content = root;
        this.categories.SelectedIndex = 0;
    }

    /// <summary>Gets the session preference draft only after explicit user acceptance.</summary>
    internal ApplicationPreferencePreview? SessionSelection { get; private set; }

    /// <summary>Gets Number of real catalog rows after the bounded literal search.</summary>
    internal int VisibleInventoryCount => this.visibleInventory.Count;

    /// <summary>Gets First real original control ID after searching.</summary>
    internal string? FirstInventoryId => this.visibleInventory.Count == 0 ? null : this.visibleInventory[0].Id;

    /// <summary>Gets the required REV018 Settings section count.</summary>
    internal int CategoryCount { get; } = Categories.Length;

    /// <summary>Gets a value indicating whether read-only storage preflight is available.</summary>
    internal bool StorageReviewEnabled => this.storageReview.IsEnabled &&
        this.storagePanel.Visibility == Visibility.Visible;

    /// <summary>Gets a value indicating whether the in-memory Storage DPAPI diagnostic is available.</summary>
    internal bool CryptoReviewEnabled => this.cryptoReview.IsEnabled &&
        this.storagePanel.Visibility == Visibility.Visible;

    /// <summary>Gets a value indicating whether actual source-backed About review is available.</summary>
    internal bool AboutReviewEnabled => this.aboutRefresh.IsEnabled &&
        this.aboutPanel.Visibility == Visibility.Visible;

    /// <summary>Gets the independently source-backed process and catalog identity.</summary>
    internal string AboutReviewStatus => this.aboutResult.Text;

    /// <summary>Gets a value indicating whether source-verified native offline help is visible and refreshable.</summary>
    internal bool HelpReviewEnabled => this.helpRefresh.IsEnabled &&
        this.helpPanel.Visibility == Visibility.Visible;

    /// <summary>Gets the digest-verified offline user guide and immutable original help population.</summary>
    internal string HelpReviewStatus => this.helpGuide.Text;

    /// <summary>Gets a value indicating whether source-bound Security review is visible and can request aggregate observations.</summary>
    internal bool SecurityReviewEnabled => this.securityObserve.IsEnabled &&
        this.securityPanel.Visibility == Visibility.Visible;

    /// <summary>Gets the source-based controls and explicitly unknown security observations.</summary>
    internal string SecurityReviewStatus => this.securityResult.Text;

    /// <summary>Gets a value indicating whether original source-provenance evidence is visible and refreshable.</summary>
    internal bool BaselineSourcesReviewEnabled => this.baselineRefresh.IsEnabled &&
        this.baselinePanel.Visibility == Visibility.Visible;

    /// <summary>Gets immutable original control references and the four-source admission gaps.</summary>
    internal string BaselineSourcesReviewStatus => this.baselineResult.Text;

    /// <summary>Gets a value indicating whether source-bound event-count review is visible and user-initiated.</summary>
    internal bool NotificationsReviewEnabled => this.notificationsInspect.IsEnabled &&
        this.notificationsPanel.Visibility == Visibility.Visible;

    /// <summary>Gets the native source-bound notification denial and unrequested event-count state.</summary>
    internal string NotificationsReviewStatus => this.notificationsResult.Text;

    /// <summary>Gets a value indicating whether local native integration prerequisites can be refreshed without credentials.</summary>
    internal bool IntegrationsReviewEnabled => this.integrationsRefresh.IsEnabled &&
        this.integrationsPanel.Visibility == Visibility.Visible;

    /// <summary>Gets source-verified original controls and the explicit no-connector native runtime report.</summary>
    internal string IntegrationsReviewStatus => this.integrationsResult.Text;

    /// <summary>Gets Non-authorizing crypto result, never settings persistence.</summary>
    internal string CryptoReviewStatus => this.cryptoResult.Text;

    /// <summary>Gets a value indicating whether persistent Save is enabled; this remains false by policy.</summary>
    internal bool PersistentSaveEnabled => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets Preview of preflight status; no filesystem writes or policy operations.</summary>
    internal string StorageReviewStatus => this.storageResult.Text;

    /// <summary>Gets the selected category.</summary>
    internal string? CurrentCategory => this.categories.SelectedItem as string;

    /// <summary>Gets source-bound category description and unsupported feature restrictions.</summary>
    internal string CurrentStatus => this.status.Text;

    /// <summary>Gets the source-bound real catalog count without inventing scan results.</summary>
    internal int ReportingCatalogCount => this.reportCatalog.Count;

    /// <summary>Sets a report-only search filter; never scans Windows or applies policies.</summary>
    /// <param name="filter">Bounded read-only source input used for qualification.</param>
    internal void SearchInventory(string filter) => this.inventorySearch.Text = filter;

    /// <summary>Resets only uncommitted app preferences, distinct from Windows defaults.</summary>
    internal void ResetDraft()
    {
        ApplicationPreferencePreview defaults = ApplicationPreferencePreviewCodec.Defaults();
        this.themes.SelectedItem = defaults.Theme;
        this.density.SelectedItem = defaults.Density;
        this.reducedMotion.IsChecked = defaults.ReducedMotion;
        this.showTooltips.IsChecked = defaults.ShowTooltips;
        this.startMaximized.IsChecked = defaults.StartMaximized;
        this.rememberLastPage.IsChecked = defaults.RememberLastPage;
        this.concurrency.SelectedItem = defaults.MaxParallelAssessments.ToString(CultureInfo.InvariantCulture);
        this.timeout.Text = defaults.AssessmentTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
        this.reportFormat.SelectedItem = defaults.ReportFormat;
        this.preview.Text = ApplicationPreferencePreviewCodec.Export(defaults);
        this.status.Text = "App draft reset to defaults. No Windows policy, file or active preference was changed.";
    }

    /// <summary>
    /// Imports a pasted JSON settings draft only after strict validation. It never saves to disk,
    /// starts a scan, changes Windows policies or accepts an unsupported notification backend.
    /// Validation rejection leaves the currently displayed draft unchanged.
    /// </summary>
    /// <param name="json">Bounded JSON draft input.</param>
    /// <returns>True if the in-memory draft is accepted.</returns>
    internal bool TryImportDraft(string? json)
    {
        ApplicationPreferencePreview candidate;
        try
        {
            candidate = ApplicationPreferencePreviewCodec.Import(json);
        }
        catch (InvalidDataException)
        {
            this.status.Text = "Rejected untrusted or unsupported JSON. Existing draft unchanged; no files or Windows policy changes.";
            return false;
        }

        this.themes.SelectedItem = candidate.Theme;
        this.density.SelectedItem = candidate.Density;
        this.reducedMotion.IsChecked = candidate.ReducedMotion;
        this.showTooltips.IsChecked = candidate.ShowTooltips;
        this.startMaximized.IsChecked = candidate.StartMaximized;
        this.rememberLastPage.IsChecked = candidate.RememberLastPage;
        this.concurrency.SelectedItem = candidate.MaxParallelAssessments.ToString(CultureInfo.InvariantCulture);
        this.timeout.Text = candidate.AssessmentTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
        this.reportFormat.SelectedItem = candidate.ReportFormat;
        this.preview.Text = ApplicationPreferencePreviewCodec.Export(candidate);
        this.status.Text = "Validated pasted JSON for this session draft only. Nothing saved, activated or applied.";
        return true;
    }

    /// <summary>
    /// Compiled offline verification that all Settings categories route to the correct
    /// native panel without enabling storage or privileged operations.
    /// </summary>
    internal void VerifyCategoryRouting()
    {
        string[] categoryNames =
        [
            "General", "Appearance", "Behavior", "Assessment/Execution",
            "Security", "Baseline Sources", "Reporting", "Notifications",
            "Storage", "Integrations", "Advanced", "About", "Help",
        ];
        if (!Categories.SequenceEqual(categoryNames, StringComparer.Ordinal))
        {
            throw new InvalidOperationException("REV018 Settings category identity changed.");
        }

        string prior = this.CurrentCategory ?? "General";
        try
        {
            foreach (string category in categoryNames)
            {
                this.SelectCategory(category);
                if (this.HasInvalidCategoryVisibility(category) ||
                    this.HasInvalidCategoryEvidence(category))
                {
                    throw new InvalidOperationException("Settings page leaked unavailable controls or authority.");
                }
            }
        }
        finally
        {
            this.SelectCategory(prior);
        }
    }

    /// <summary>Preserves the original per-category fail-closed visibility verification.</summary>
    /// <param name="category">The selected category to validate without changing authority.</param>
    /// <returns>True if any expected visibility or bounded action state is violated.</returns>
    private bool HasInvalidCategoryVisibility(string category)
    {
        bool general = string.Equals(category, "General", StringComparison.Ordinal);
        bool appearance = string.Equals(category, "Appearance", StringComparison.Ordinal);
        bool behavior = string.Equals(category, "Behavior", StringComparison.Ordinal);
        bool execution = string.Equals(category, "Assessment/Execution", StringComparison.Ordinal);
        bool reporting = string.Equals(category, "Reporting", StringComparison.Ordinal);
        bool storage = string.Equals(category, "Storage", StringComparison.Ordinal);
        bool advanced = string.Equals(category, "Advanced", StringComparison.Ordinal);
        bool about = string.Equals(category, "About", StringComparison.Ordinal);
        bool help = string.Equals(category, "Help", StringComparison.Ordinal);
        bool security = string.Equals(category, "Security", StringComparison.Ordinal);
        bool baseline = string.Equals(category, "Baseline Sources", StringComparison.Ordinal);
        bool notifications = string.Equals(category, "Notifications", StringComparison.Ordinal);
        bool integrations = string.Equals(category, "Integrations", StringComparison.Ordinal);
        bool unsupported = !general && !appearance && !behavior && !execution &&
            !reporting && !storage && !advanced && !about && !help && !security && !baseline &&
            !notifications && !integrations;
        return
            (this.appearanceDraft.Visibility == Visibility.Visible) != (general || appearance) ||
            (this.behaviorDraft.Visibility == Visibility.Visible) != (general || behavior) ||
            (this.assessmentDraft.Visibility == Visibility.Visible) != (general || execution || advanced) ||
            (this.reportingDraft.Visibility == Visibility.Visible) != reporting ||
            (this.exchangeDraft.Visibility == Visibility.Visible) != (general || advanced) ||
            (this.categoryExplanation.Visibility == Visibility.Visible) != unsupported ||
            (this.storagePanel.Visibility == Visibility.Visible) != storage ||
            (this.aboutPanel.Visibility == Visibility.Visible) != about ||
            this.aboutRefresh.IsEnabled != about ||
            (this.helpPanel.Visibility == Visibility.Visible) != help ||
            this.helpRefresh.IsEnabled != help ||
            (this.securityPanel.Visibility == Visibility.Visible) != security ||
            this.securityObserve.IsEnabled != security ||
            (this.baselinePanel.Visibility == Visibility.Visible) != baseline ||
            this.baselineRefresh.IsEnabled != baseline ||
            (this.notificationsPanel.Visibility == Visibility.Visible) != notifications ||
            this.notificationsInspect.IsEnabled != notifications ||
            (this.integrationsPanel.Visibility == Visibility.Visible) != integrations ||
            this.integrationsRefresh.IsEnabled != integrations;
    }

    /// <summary>Preserves the original read-only evidence and persistence-denial checks.</summary>
    /// <param name="category">The selected category whose evidence must be checked.</param>
    /// <returns>True if any read-only safety evidence or Save denial is violated.</returns>
    private bool HasInvalidCategoryEvidence(string category)
    {
        bool integrations = string.Equals(category, "Integrations", StringComparison.Ordinal);
        bool notifications = string.Equals(category, "Notifications", StringComparison.Ordinal);
        bool baseline = string.Equals(category, "Baseline Sources", StringComparison.Ordinal);
        bool security = string.Equals(category, "Security", StringComparison.Ordinal);
        bool help = string.Equals(category, "Help", StringComparison.Ordinal);
        bool about = string.Equals(category, "About", StringComparison.Ordinal);
        bool reporting = string.Equals(category, "Reporting", StringComparison.Ordinal);
        bool storage = string.Equals(category, "Storage", StringComparison.Ordinal);

        return
            (integrations && (!this.integrationsResult.Text.Contains("Original security controls=342", StringComparison.Ordinal) ||
            !this.integrationsResult.Text.Contains("External integrations: Not configured", StringComparison.Ordinal) ||
            !this.integrationsResult.Text.Contains("Credentials, tokens, browser sessions", StringComparison.Ordinal) ||
            !this.integrationsResult.Text.Contains("credential activation: Disabled", StringComparison.Ordinal) ||
            !this.integrationsResult.Text.Contains("effective compliance Unknown", StringComparison.Ordinal))) ||
            (notifications && (!this.notificationsResult.Text.Contains("Original security controls=342", StringComparison.Ordinal) ||
            !this.notificationsResult.Text.Contains("Notification transport enabled: No", StringComparison.Ordinal) ||
            !this.notificationsResult.Text.Contains("Event Logs: Unknown (not requested)", StringComparison.Ordinal) ||
            !this.notificationsResult.Text.Contains("host compliance: Unknown", StringComparison.Ordinal) ||
            !this.notificationsResult.Text.Contains("Persistent Save, notification emission", StringComparison.Ordinal))) ||
            (baseline && (!this.baselineResult.Text.Contains("Original security controls=342", StringComparison.Ordinal) ||
            !this.baselineResult.Text.Contains("ASD hardening guidance", StringComparison.Ordinal) ||
            !this.baselineResult.Text.Contains("Microsoft Security Baselines", StringComparison.Ordinal) ||
            !this.baselineResult.Text.Contains("CIS Windows 11 Benchmark", StringComparison.Ordinal) ||
            !this.baselineResult.Text.Contains("DISA STIG Windows 11", StringComparison.Ordinal) ||
            !this.baselineResult.Text.Contains("Effective compliance: Unknown", StringComparison.Ordinal))) ||
            (security && (!this.securityResult.Text.Contains("Original security controls=342", StringComparison.Ordinal) ||
            !this.securityResult.Text.Contains("Unknown (not requested)", StringComparison.Ordinal) ||
            !this.securityResult.Text.Contains("Apply, Reset to Windows Defaults", StringComparison.Ordinal))) ||
            (help && (!this.helpGuide.Text.Contains("Digest-verified original help articles=342", StringComparison.Ordinal) ||
            !this.helpGuide.Text.Contains("Effective compliance: Unknown", StringComparison.Ordinal))) ||
            (about && (!this.aboutResult.Text.Contains("Original security controls=342", StringComparison.Ordinal) ||
            !this.aboutResult.Text.Contains("not a signed or qualified production installer", StringComparison.Ordinal))) ||
            (this.inventoryPanel.Visibility == Visibility.Visible) != reporting ||
            this.exportCatalogReport.IsEnabled != reporting ||
            (this.storageReview.IsEnabled && this.cryptoReview.IsEnabled) != storage ||
            this.PersistentSaveEnabled || this.SessionSelection is not null;
    }

    /// <summary>Displays only safe status text; forged persistent authorization is rejected.</summary>
    /// <param name="report">Bounded read-only source input used for qualification.</param>
    internal void DisplayCryptoReadiness(PreferenceCryptoDiagnosticReport? report)
    {
        this.cryptoResult.Text = ReadOnlyPreferenceCryptoDiagnostic.Format(report);
    }

    /// <summary>Displays a read-only report without enabling Save, migration or Apply/Reset.</summary>
    /// <param name="report">Bounded read-only source input used for qualification.</param>
    internal void DisplayStorageReadiness(PreferenceStorageReadinessReport? report)
    {
        this.storageResult.Text = ReadOnlyPreferenceStorageStatus.Format(report);
    }

    /// <summary>Selects a category for compiled offline UI qualification.</summary>
    /// <param name="category">Bounded read-only source input used for qualification.</param>
    internal void SelectCategory(string category) => this.categories.SelectedItem = category;

    /// <summary>Selects one of the two already admitted visual palettes for offline UI qualification.</summary>
    /// <param name="theme">Bounded read-only source input used for qualification.</param>
    internal void SelectTheme(string theme) => this.themes.SelectedItem = theme;

    /// <summary>Validates the current in-memory draft without touching Windows or disk.</summary>
    /// <returns>Validated in-memory settings.</returns>
    internal ApplicationPreferencePreview PreviewDraft()
    {
        if (!int.TryParse(this.timeout.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedTimeout) ||
            !int.TryParse(
                this.concurrency.SelectedItem as string,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out int workers))
        {
            throw new InvalidDataException("Assessment numeric preference is invalid.");
        }

        var result = this.initial with
        {
            Theme = this.themes.SelectedItem as string ?? string.Empty,
            Density = this.density.SelectedItem as string ?? string.Empty,
            ReducedMotion = this.reducedMotion.IsChecked == true,
            ShowTooltips = this.showTooltips.IsChecked == true,
            StartMaximized = this.startMaximized.IsChecked == true,
            RememberLastPage = this.rememberLastPage.IsChecked == true,
            MaxParallelAssessments = workers,
            AssessmentTimeoutSeconds = parsedTimeout,
            ReportFormat = this.reportFormat.SelectedItem as string ?? string.Empty,
            NotificationsEnabled = false,
        };
        ApplicationPreferencePreviewCodec.RequireValid(result);
        return result;
    }

    /// <summary>Formats a real catalog as uninspected, without file writes or compliance claims.</summary>
    /// <returns>Bounded CSV or HTML catalog preview.</returns>
    internal string PreviewCatalogReport()
    {
        IReadOnlyList<ReadOnlyAssessmentReportRow> inventory =
            ReadOnlyAssessmentReportFormatter.Uninspected(this.reportCatalog);
        return string.Equals(this.reportFormat.SelectedItem as string, "CSV", StringComparison.Ordinal)
            ? ReadOnlyAssessmentReportFormatter.Csv(inventory)
            : ReadOnlyAssessmentReportFormatter.Html(inventory);
    }

    private static TextBlock Line(string text, int size)
    {
        var line = new TextBlock
        {
            Text = text,
            FontSize = size,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 7, 0, 8),
        };
        line.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextPrimary");
        return line;
    }

    private static ComboBox Choice(string name, string[] options, string selection)
    {
        var choice = new ComboBox
        {
            Width = 255,
            Height = 34,
            FontSize = 14,
            HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 0, 0, 8),
        };
        foreach (string item in options)
        {
            choice.Items.Add(item);
        }

        choice.SelectedItem = selection;
        AutomationProperties.SetName(choice, name);
        return choice;
    }

    private static DockPanel CreateSettingsHeader()
    {
        var root = new DockPanel { Margin = new Thickness(16) };
        root.SetResourceReference(Panel.BackgroundProperty, "Indigo.WindowBackground");
        var heading = Line("Application Settings — 13 child categories", 21);
        DockPanel.SetDock(heading, Dock.Top);
        root.Children.Add(heading);
        var caution = Line(
            "Preview/Save for this session only. Persistent settings, notifications, snapshots, " +
            "scheduled tasks and Windows policy Apply/Reset are NOT qualified or enabled.",
            13);
        caution.Margin = new Thickness(0, 4, 0, 14);
        caution.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        DockPanel.SetDock(caution, Dock.Top);
        root.Children.Add(caution);
        return root;
    }

    private async Task TestEncryptionAsync()
    {
        if (!this.CryptoReviewEnabled)
        {
            return;
        }

        this.cryptoReview.IsEnabled = false;
        try
        {
            PreferenceCryptoDiagnosticReport result = await Task.Run(
                ReadOnlyPreferenceCryptoDiagnostic.RunCurrentUser).ConfigureAwait(true);
            this.DisplayCryptoReadiness(result);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or CryptographicException or InvalidOperationException or
            ArgumentException or NotSupportedException)
        {
            this.DisplayCryptoReadiness(null);
        }
        finally
        {
            this.cryptoReview.IsEnabled =
                string.Equals(this.CurrentCategory, "Storage", StringComparison.Ordinal);
        }
    }

    private async Task InspectStorageAsync()
    {
        if (!this.StorageReviewEnabled)
        {
            return;
        }

        this.storageReview.IsEnabled = false;
        try
        {
            PreferenceStorageReadinessReport report = await Task.Run(
                ReadOnlyPreferenceStorageStatus.InspectCurrentUser).ConfigureAwait(true);
            this.DisplayStorageReadiness(report);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or InvalidOperationException or
            ArgumentException or NotSupportedException)
        {
            this.DisplayStorageReadiness(null);
        }
        finally
        {
            this.storageReview.IsEnabled =
                string.Equals(this.CurrentCategory, "Storage", StringComparison.Ordinal);
        }
    }

    private void ConfigurePreferenceInputs(ApplicationPreferencePreview initial)
    {
        this.timeout.Text = initial.AssessmentTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
        this.timeout.Width = 150;
        this.timeout.Height = 34;
        this.timeout.FontSize = 14;
        this.timeout.HorizontalAlignment = HorizontalAlignment.Left;
        this.timeout.Margin = new Thickness(0, 2, 0, 8);
        this.timeout.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        AutomationProperties.SetName(this.timeout, "Read-only assessment timeout draft in seconds");
        this.reducedMotion.Content = "Reduced motion";
        this.reducedMotion.IsChecked = initial.ReducedMotion;
        this.showTooltips.Content = "Show tooltips";
        this.showTooltips.IsChecked = initial.ShowTooltips;
        this.startMaximized.Content = "Start maximized";
        this.startMaximized.IsChecked = initial.StartMaximized;
        this.rememberLastPage.Content = "Remember last page (draft only)";
        this.rememberLastPage.IsChecked = initial.RememberLastPage;
        foreach (CheckBox option in new[]
        {
            this.reducedMotion,
            this.showTooltips,
            this.startMaximized,
            this.rememberLastPage,
        })
        {
            option.FontSize = 13;
            option.Margin = new Thickness(2, 4, 0, 6);
            option.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
            AutomationProperties.SetName(option, option.Content as string ?? "Application preference");
        }
    }

    private void AddSettingsActions(DockPanel root)
    {
        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 12, 0, 0),
        };
        var validate = new Button
        {
            Content = "Validate draft",
            MinWidth = 125,
            FontSize = 13,
            Margin = new Thickness(4, 0, 4, 0),
        };
        validate.Click += (_, _) => this.ValidatePreview();
        var use = new Button
        {
            Content = "Use in current session",
            MinWidth = 170,
            FontSize = 13,
            Margin = new Thickness(4, 0, 4, 0),
        };
        use.Click += (_, _) =>
        {
            if (this.ValidatePreview())
            {
                this.SessionSelection = this.PreviewDraft();
                this.DialogResult = true;
            }
        };
        var cancel = new Button
        {
            Content = "Cancel",
            MinWidth = 85,
            IsCancel = true,
            FontSize = 13,
            Margin = new Thickness(4, 0, 4, 0),
        };
        cancel.Click += (_, _) => this.Close();
        actions.Children.Add(validate);
        actions.Children.Add(use);
        actions.Children.Add(cancel);
        DockPanel.SetDock(actions, Dock.Bottom);
        root.Children.Add(actions);
    }

    private Grid CreateSettingsColumns()
    {
        var columns = new Grid();
        columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 155 });
        columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star), MinWidth = 370 });
        this.categories.Margin = new Thickness(0, 0, 14, 0);
        this.categories.FontSize = 13;
        this.categories.FontFamily = new FontFamily("Segoe UI");
        this.categories.BorderThickness = new Thickness(1);
        this.categories.SetResourceReference(Control.BackgroundProperty, "Indigo.PanelRaisedBackground");
        this.categories.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        this.categories.SetResourceReference(Control.BorderBrushProperty, "Indigo.PanelOutline");
        ScrollViewer.SetHorizontalScrollBarVisibility(this.categories, ScrollBarVisibility.Disabled);
        var itemStyle = new Style(typeof(ListBoxItem))
        {
            BasedOn = (Style)this.FindResource("Indigo.RoundedNavigationItemStyle"),
        };
        itemStyle.Setters.Add(new Setter(Control.FontSizeProperty, 13.0));
        itemStyle.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(10, 8, 10, 8)));
        itemStyle.Setters.Add(new Setter(Control.HorizontalContentAlignmentProperty, HorizontalAlignment.Left));
        itemStyle.Setters.Add(new Setter(Control.ForegroundProperty, this.FindResource("Indigo.TextPrimary")));
        var selected = new Trigger
        {
            Property = ListBoxItem.IsSelectedProperty,
            Value = true,
        };
        selected.Setters.Add(new Setter(Control.BackgroundProperty, this.FindResource("Indigo.NavigationSelectedBackground")));
        itemStyle.Triggers.Add(selected);
        this.categories.ItemContainerStyle = itemStyle;
        AutomationProperties.SetName(this.categories, "REV018 application settings categories");
        foreach (string category in Categories)
        {
            this.categories.Items.Add(category);
        }

        this.categories.SelectionChanged += (_, _) => this.UpdateStatus();
        columns.Children.Add(this.categories);
        return columns;
    }

    private void ConfigureStoragePreflight(StackPanel editor)
    {
        this.storagePanel.Children.Add(Line("Existing current-user preference storage — read-only custody preflight", 16));
        this.storagePanel.Children.Add(Line(
            "No files, directories, ACLs or Windows policies will be created or modified. " +
            "This review never authorizes persistent Save or migration.",
            13));
        this.storageReview.Content = "Check existing preference storage custody (read-only)";
        this.storageReview.MinWidth = 340;
        this.storageReview.FontSize = 13;
        this.storageReview.Margin = new Thickness(0, 9, 0, 12);
        this.storageReview.HorizontalAlignment = HorizontalAlignment.Left;
        this.storageReview.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(
            this.storageReview,
            "Read-only existing current-user storage preflight; no settings Save or Windows policy action");
        this.storageReview.Click += async (_, _) => await this.InspectStorageAsync().ConfigureAwait(true);
        this.storagePanel.Children.Add(this.storageReview);
        this.storageResult.Text = ReadOnlyPreferenceStorageStatus.Format(null);
        this.storageResult.TextWrapping = TextWrapping.Wrap;
        this.storageResult.Margin = new Thickness(0, 6, 0, 13);
        this.storageResult.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        AutomationProperties.SetName(
            this.storageResult,
            "Non-authorizing existing preference storage preflight status");
        this.storagePanel.Children.Add(this.storageResult);
        this.storagePanel.Children.Add(Line(
            "Current-user preference encryption — memory-only diagnostic", 16));
        this.storagePanel.Children.Add(Line(
            "Creates only temporary in-memory test data. Verifies DPAPI encryption, " +
            "authentication and generation rejection. No disk Save, migration or policy changes.",
            13));
        this.cryptoReview.Content = "Test current-user encryption in memory";
        this.cryptoReview.MinWidth = 340;
        this.cryptoReview.FontSize = 13;
        this.cryptoReview.Margin = new Thickness(0, 9, 0, 12);
        this.cryptoReview.HorizontalAlignment = HorizontalAlignment.Left;
        this.cryptoReview.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(
            this.cryptoReview,
            "Test current Windows user DPAPI preferences encryption in memory only; never saves");
        this.cryptoReview.Click += async (_, _) => await this.TestEncryptionAsync().ConfigureAwait(true);
        this.storagePanel.Children.Add(this.cryptoReview);
        this.cryptoResult.Text = ReadOnlyPreferenceCryptoDiagnostic.Format(null);
        this.cryptoResult.TextWrapping = TextWrapping.Wrap;
        this.cryptoResult.Margin = new Thickness(0, 6, 0, 14);
        this.cryptoResult.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        AutomationProperties.SetName(
            this.cryptoResult,
            "Non-authorizing current-user encryption diagnostic status");
        this.storagePanel.Children.Add(this.cryptoResult);
        editor.Children.Add(this.storagePanel);
    }

    private void ConfigureAboutReview(StackPanel editor)
    {
        this.aboutPanel.Children.Add(Line("About — native executable and original catalog", 16));
        this.aboutPanel.Children.Add(Line(
            "Source-backed, read-only observations. No signed-release, compliance, " +
            "persistent Save or privileged Windows policy authority.",
            13));
        this.aboutRefresh.Content = "Refresh observed native About evidence";
        this.aboutRefresh.MinWidth = 320;
        this.aboutRefresh.FontSize = 13;
        this.aboutRefresh.Margin = new Thickness(0, 10, 0, 12);
        this.aboutRefresh.HorizontalAlignment = HorizontalAlignment.Left;
        this.aboutRefresh.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(
            this.aboutRefresh, "Refresh actual process identity and original security catalog without policy writes");
        this.aboutRefresh.Click += (_, _) => this.RefreshAboutReview();
        this.aboutPanel.Children.Add(this.aboutRefresh);
        this.aboutResult.TextWrapping = TextWrapping.Wrap;
        this.aboutResult.Margin = new Thickness(0, 6, 0, 14);
        this.aboutResult.FontSize = 13;
        this.aboutResult.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.TextPrimary");
        AutomationProperties.SetName(
            this.aboutResult, "Actual native assembly, runtime and 342-rule inventory, not effective compliance");
        this.aboutPanel.Children.Add(this.aboutResult);
        this.aboutPanel.Visibility = Visibility.Collapsed;
        this.aboutRefresh.IsEnabled = false;
        editor.Children.Add(this.aboutPanel);
    }

    private void RefreshAboutReview()
    {
        try
        {
            IReadOnlyList<string> result = ReadOnlyNativeAboutEvidence.Read(Catalog.LoadEmbedded());
            this.aboutResult.Text = string.Join(Environment.NewLine + Environment.NewLine, result);
        }
        catch (InvalidDataException)
        {
            this.aboutResult.Text =
                "About evidence unavailable: original catalog integrity not admitted; " +
                "release, compliance, Save and Windows policy actions remain blocked.";
        }
    }

    private void ConfigureHelpReview(StackPanel editor)
    {
        this.helpPanel.Children.Add(Line("Help — digest-verified original offline user guide", 16));
        this.helpPanel.Children.Add(Line(
            "342 original help articles are source-verified. Help is informational, never a baseline " +
            "approval, Windows policy action, privileged reset or persistent Save.",
            13));
        this.helpRefresh.Content = "Refresh verified offline guide";
        this.helpRefresh.MinWidth = 320;
        this.helpRefresh.FontSize = 13;
        this.helpRefresh.Margin = new Thickness(0, 10, 0, 12);
        this.helpRefresh.HorizontalAlignment = HorizontalAlignment.Left;
        this.helpRefresh.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(
            this.helpRefresh, "Refresh digest-verified embedded help without network or Windows policy writes");
        this.helpRefresh.Click += (_, _) => this.RefreshHelpReview();
        this.helpPanel.Children.Add(this.helpRefresh);
        this.helpGuide.IsReadOnly = true;
        this.helpGuide.IsReadOnlyCaretVisible = true;
        this.helpGuide.AcceptsReturn = true;
        this.helpGuide.TextWrapping = TextWrapping.Wrap;
        this.helpGuide.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.helpGuide.Height = 380;
        this.helpGuide.FontSize = 13;
        this.helpGuide.Margin = new Thickness(0, 6, 0, 14);
        this.helpGuide.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        AutomationProperties.SetName(
            this.helpGuide, "Native verified offline user guide and 342 informational original rule articles");
        this.helpPanel.Children.Add(this.helpGuide);
        this.helpPanel.Visibility = Visibility.Collapsed;
        this.helpRefresh.IsEnabled = false;
        editor.Children.Add(this.helpPanel);
    }

    private void RefreshHelpReview()
    {
        try
        {
            IReadOnlyList<string> report = ReadOnlySettingsHelpEvidence.Read(Catalog.LoadEmbedded());
            this.helpGuide.Text = string.Join(Environment.NewLine + Environment.NewLine, report);
        }
        catch (InvalidDataException)
        {
            this.helpGuide.Text =
                "Embedded Help source validation failed. Guidance, baseline admission, " +
                "privileged Apply/Reset and persistent Save remain unavailable.";
        }
    }

    private void ConfigureSecurityReview(StackPanel editor)
    {
        this.securityPanel.Children.Add(Line("Security — original controls and aggregate service indicators", 16));
        this.securityPanel.Children.Add(Line(
            "Read-only verified catalog; optional non-identifying Windows service observations. " +
            "No privileged policy Apply, Reset or persistence.",
            13));
        this.securityObserve.Content = "Inspect aggregate Windows service indicators (read-only)";
        this.securityObserve.MinWidth = 330;
        this.securityObserve.FontSize = 13;
        this.securityObserve.Margin = new Thickness(0, 10, 0, 12);
        this.securityObserve.HorizontalAlignment = HorizontalAlignment.Left;
        this.securityObserve.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(
            this.securityObserve, "Read-only service counts, never service names, privileges or policy changes");
        this.securityObserve.Click += async (_, _) => await this.InspectSecurityAsync().ConfigureAwait(true);
        this.securityPanel.Children.Add(this.securityObserve);
        this.securityResult.IsReadOnly = true;
        this.securityResult.AcceptsReturn = true;
        this.securityResult.TextWrapping = TextWrapping.Wrap;
        this.securityResult.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.securityResult.Height = 310;
        this.securityResult.FontSize = 13;
        this.securityResult.Margin = new Thickness(0, 6, 0, 14);
        this.securityResult.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        AutomationProperties.SetName(
            this.securityResult, "Original 342 security controls and read-only aggregate observation status");
        this.securityPanel.Children.Add(this.securityResult);
        this.securityPanel.Visibility = Visibility.Collapsed;
        this.securityObserve.IsEnabled = false;
        editor.Children.Add(this.securityPanel);
    }

    private void RefreshSecuritySource()
    {
        try
        {
            IReadOnlyList<string> report = ReadOnlySettingsSecurityEvidence.Read(Catalog.LoadEmbedded());
            this.securityResult.Text = string.Join(Environment.NewLine + Environment.NewLine, report);
        }
        catch (InvalidDataException)
        {
            this.securityResult.Text =
                "Original security catalog rejected. No service observation or privileged authority granted.";
        }
    }

    private async Task InspectSecurityAsync()
    {
        this.securityObserve.IsEnabled = false;
        try
        {
            IReadOnlyList<string> source = ReadOnlySettingsSecurityEvidence.Read(Catalog.LoadEmbedded());
            IReadOnlyList<string> services = await Task.Run(
                ReadOnlyEventServiceObservations.ReadServiceSecurity).ConfigureAwait(true);
            if (this.securityPanel.Visibility == Visibility.Visible)
            {
                this.securityResult.Text = string.Join(Environment.NewLine + Environment.NewLine, source) +
                    Environment.NewLine + Environment.NewLine + string.Join(Environment.NewLine, services);
            }
        }
        catch (Exception error) when (error is InvalidDataException or InvalidOperationException or
            UnauthorizedAccessException or System.Security.SecurityException)
        {
            this.securityResult.Text =
                "Security observations unavailable. Compliance and privileged policy operations remain blocked.";
        }
        finally
        {
            this.securityObserve.IsEnabled = this.securityPanel.Visibility == Visibility.Visible;
        }
    }

    private void ConfigureBaselineSourcesReview(StackPanel editor)
    {
        this.baselinePanel.Children.Add(Line("Baseline Sources — original references and admission gaps", 16));
        this.baselinePanel.Children.Add(Line(
            "Source-bound local catalog provenance only. The four authoritative official source packages " +
            "and their 342-rule crosswalk still require independent publisher and version approval.",
            13));
        this.baselineRefresh.Content = "Refresh immutable baseline provenance (read-only)";
        this.baselineRefresh.MinWidth = 330;
        this.baselineRefresh.FontSize = 13;
        this.baselineRefresh.Margin = new Thickness(0, 10, 0, 12);
        this.baselineRefresh.HorizontalAlignment = HorizontalAlignment.Left;
        this.baselineRefresh.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(
            this.baselineRefresh, "Refresh original catalog source references only, no import or policy action");
        this.baselineRefresh.Click += (_, _) => this.RefreshBaselineSources();
        this.baselinePanel.Children.Add(this.baselineRefresh);
        this.baselineResult.IsReadOnly = true;
        this.baselineResult.AcceptsReturn = true;
        this.baselineResult.TextWrapping = TextWrapping.Wrap;
        this.baselineResult.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.baselineResult.Height = 340;
        this.baselineResult.FontSize = 13;
        this.baselineResult.Margin = new Thickness(0, 6, 0, 14);
        this.baselineResult.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        AutomationProperties.SetName(
            this.baselineResult, "Four original baseline sources unverified; 342 original controls, no Apply or Reset");
        this.baselinePanel.Children.Add(this.baselineResult);
        this.baselinePanel.Visibility = Visibility.Collapsed;
        this.baselineRefresh.IsEnabled = false;
        editor.Children.Add(this.baselinePanel);
    }

    private void RefreshBaselineSources()
    {
        try
        {
            IReadOnlyList<string> report = ReadOnlySettingsBaselineSourcesEvidence.Read(Catalog.LoadEmbedded());
            this.baselineResult.Text = string.Join(Environment.NewLine + Environment.NewLine, report);
        }
        catch (InvalidDataException)
        {
            this.baselineResult.Text =
                "Original source validation rejected. No baseline approval, import or policy authority granted.";
        }
    }

    private void ConfigureNotificationsReview(StackPanel editor)
    {
        this.notificationsPanel.Children.Add(Line("Notifications — local event-count review only", 16));
        this.notificationsPanel.Children.Add(Line(
            "Notification sending, scheduled triggers and background monitoring are not authorized. " +
            "Only an explicit click inspects aggregate classic Windows event-log counts.",
            13));
        this.notificationsInspect.Content = "Inspect classic Windows log counts (read-only)";
        this.notificationsInspect.MinWidth = 340;
        this.notificationsInspect.FontSize = 13;
        this.notificationsInspect.Margin = new Thickness(0, 10, 0, 12);
        this.notificationsInspect.HorizontalAlignment = HorizontalAlignment.Left;
        this.notificationsInspect.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(
            this.notificationsInspect, "Read classic Windows log record counts only; never access event entries");
        this.notificationsInspect.Click += async (_, _) => await this.InspectNotificationLogsAsync().ConfigureAwait(true);
        this.notificationsPanel.Children.Add(this.notificationsInspect);
        this.notificationsResult.IsReadOnly = true;
        this.notificationsResult.AcceptsReturn = true;
        this.notificationsResult.TextWrapping = TextWrapping.Wrap;
        this.notificationsResult.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.notificationsResult.Height = 335;
        this.notificationsResult.FontSize = 13;
        this.notificationsResult.Margin = new Thickness(0, 6, 0, 14);
        this.notificationsResult.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        AutomationProperties.SetName(
            this.notificationsResult, "Original 342-control notification denial and optional non-identifying event log counts");
        this.notificationsPanel.Children.Add(this.notificationsResult);
        this.notificationsPanel.Visibility = Visibility.Collapsed;
        this.notificationsInspect.IsEnabled = false;
        editor.Children.Add(this.notificationsPanel);
    }

    private void RefreshNotificationsSource()
    {
        try
        {
            IReadOnlyList<string> report = ReadOnlySettingsNotificationsEvidence.Read(Catalog.LoadEmbedded());
            this.notificationsResult.Text = string.Join(Environment.NewLine + Environment.NewLine, report);
        }
        catch (InvalidDataException)
        {
            this.notificationsResult.Text =
                "Original security catalog rejected. Event counts unavailable; notification delivery denied.";
        }
    }

    private async Task InspectNotificationLogsAsync()
    {
        this.notificationsInspect.IsEnabled = false;
        try
        {
            IReadOnlyList<string> source = ReadOnlySettingsNotificationsEvidence.Read(Catalog.LoadEmbedded());
            IReadOnlyList<string> logs = await Task.Run(
                ReadOnlyEventServiceObservations.ReadEventLogs).ConfigureAwait(true);
            if (this.notificationsPanel.Visibility == Visibility.Visible)
            {
                this.notificationsResult.Text = string.Join(Environment.NewLine + Environment.NewLine, source) +
                    Environment.NewLine + Environment.NewLine + string.Join(Environment.NewLine, logs);
            }
        }
        catch (Exception error) when (error is InvalidDataException or InvalidOperationException or
            UnauthorizedAccessException or System.Security.SecurityException)
        {
            this.notificationsResult.Text =
                "Read-only event counts unavailable. Notification sending and Windows policy operations remain denied.";
        }
        finally
        {
            this.notificationsInspect.IsEnabled = this.notificationsPanel.Visibility == Visibility.Visible;
        }
    }

    private void ConfigureIntegrationsReview(StackPanel editor)
    {
        this.integrationsPanel.Children.Add(Line("Integrations — native runtime inspection only", 16));
        this.integrationsPanel.Children.Add(Line(
            "No GitHub/cloud connector authentication, network synchronization, token storage, " +
            "plugin installation or external service activity is permitted by this page.",
            13));
        this.integrationsRefresh.Content = "Refresh local .NET runtime prerequisites (read-only)";
        this.integrationsRefresh.MinWidth = 350;
        this.integrationsRefresh.FontSize = 13;
        this.integrationsRefresh.Margin = new Thickness(0, 10, 0, 12);
        this.integrationsRefresh.HorizontalAlignment = HorizontalAlignment.Left;
        this.integrationsRefresh.SetResourceReference(StyleProperty, "Indigo.RoundedButtonBaseStyle");
        AutomationProperties.SetName(
            this.integrationsRefresh, "Inspect native local process prerequisites only; no secrets or connections");
        this.integrationsRefresh.Click += (_, _) => this.RefreshIntegrationsSource();
        this.integrationsPanel.Children.Add(this.integrationsRefresh);
        this.integrationsResult.IsReadOnly = true;
        this.integrationsResult.AcceptsReturn = true;
        this.integrationsResult.TextWrapping = TextWrapping.Wrap;
        this.integrationsResult.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.integrationsResult.Height = 340;
        this.integrationsResult.FontSize = 13;
        this.integrationsResult.Margin = new Thickness(0, 6, 0, 14);
        this.integrationsResult.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        AutomationProperties.SetName(
            this.integrationsResult, "Source-verified 342 controls, local runtime prerequisites and blocked external integrations");
        this.integrationsPanel.Children.Add(this.integrationsResult);
        this.integrationsPanel.Visibility = Visibility.Collapsed;
        this.integrationsRefresh.IsEnabled = false;
        editor.Children.Add(this.integrationsPanel);
    }

    private void RefreshIntegrationsSource()
    {
        try
        {
            IReadOnlyList<string> report = ReadOnlySettingsIntegrationsEvidence.Read(
                Catalog.LoadEmbedded(),
                OperatingSystem.IsWindows(),
                Environment.Is64BitProcess,
                Environment.Version.Major);
            this.integrationsResult.Text = string.Join(Environment.NewLine + Environment.NewLine, report);
        }
        catch (InvalidDataException)
        {
            this.integrationsResult.Text =
                "Original catalog rejected. No local runtime or integration approval; secrets and policy changes denied.";
        }
    }

    private void ConfigureDraftPagesAndReportPreview()
    {
        this.appearanceDraft.Children.Add(Line("Appearance — native session draft", 16));
        this.appearanceDraft.Children.Add(this.themes);
        this.appearanceDraft.Children.Add(this.density);
        this.appearanceDraft.Children.Add(this.reducedMotion);
        this.appearanceDraft.Children.Add(this.showTooltips);
        this.behaviorDraft.Children.Add(this.startMaximized);
        this.behaviorDraft.Children.Add(this.rememberLastPage);
        this.assessmentDraft.Children.Add(Line("Assessment only — draft never starts a scan", 14));
        this.assessmentDraft.Children.Add(this.concurrency);
        this.assessmentDraft.Children.Add(Line("Assessment timeout (5–300 sec)", 12));
        this.assessmentDraft.Children.Add(this.timeout);
        this.reportingDraft.Children.Add(Line("Unactivated reporting format", 12));
        this.reportingDraft.Children.Add(this.reportFormat);
        var reportPreviewButton = new Button
        {
            Content = "Preview catalog report (read-only Unknown inventory)",
            MinWidth = 325,
            FontSize = 13,
            HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 4, 0, 10),
        };
        AutomationProperties.SetName(reportPreviewButton, "Preview non-authorizing read-only policy inventory");
        reportPreviewButton.Click += (_, _) =>
        {
            this.categories.SelectedItem = "Reporting";
            this.preview.Text = this.PreviewCatalogReport();
            this.status.Text = "Read-only catalog inventory only: all observations Unknown; no compliance verdict, file export or security policy action.";
        };
        this.reportingDraft.Children.Add(reportPreviewButton);
        this.exportCatalogReport.Content = "Export Unknown-only catalog inventory (explicit local file)";
        this.exportCatalogReport.MinWidth = 360;
        this.exportCatalogReport.HorizontalAlignment = HorizontalAlignment.Left;
        this.exportCatalogReport.Margin = new Thickness(0, 0, 0, 10);
        AutomationProperties.SetName(this.exportCatalogReport, "Explicitly save a new local Unknown-only catalog report, never host compliance");
        this.exportCatalogReport.Click += (_, _) => this.ExportCatalogReport();
        this.reportingDraft.Children.Add(this.exportCatalogReport);
    }

    /// <summary>
    /// Exports only explicit Unknown-only source inventory after a user chooses a new local file.
    /// Never captures live host observations, overwrites files or changes Windows policy.
    /// </summary>
    private void ExportCatalogReport()
    {
        ApplicationPreferencePreview settings;
        try
        {
            settings = this.PreviewDraft();
        }
        catch (InvalidDataException)
        {
            this.status.Text = "Invalid report preference. No file or Windows policy was changed.";
            return;
        }

        string ext = string.Equals(settings.ReportFormat, "CSV", StringComparison.Ordinal) ? ".csv" : ".html";
        var chooser = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export uninspected catalog only — not a compliance assessment",
            FileName = "windows-hardening-unknown-catalog",
            DefaultExt = ext,
            Filter = string.Equals(settings.ReportFormat, "CSV", StringComparison.Ordinal) ? "CSV inventory (*.csv)|*.csv" : "HTML inventory (*.html)|*.html",
            AddExtension = true,
            CheckPathExists = true,
            OverwritePrompt = true,
            ValidateNames = true,
        };
        if (chooser.ShowDialog(this) != true)
        {
            this.status.Text = "Report export canceled. No file or Windows policy was changed.";
            return;
        }

        try
        {
            ExplicitReadOnlyCatalogReportExport.SaveNew(chooser.FileName, this.reportCatalog, settings.ReportFormat);
            this.status.Text = "Saved a new Unknown-only source inventory. No live assessment, compliance verdict or Windows policy change.";
        }
        catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException or ArgumentException or System.Security.SecurityException)
        {
            this.status.Text = "Report was not exported. Choose a new ordinary local file; existing data and Windows policies were not overwritten.";
        }
    }

    private void ConfigureDraftExchangeAndNavigation()
    {
        this.exchangeDraft.Children.Add(Line(
            "Paste strict settings JSON — import to this session draft only", 12));
        this.importDraft.MaxLength = 4096;
        this.importDraft.Height = 90;
        this.importDraft.FontSize = 13;
        this.importDraft.AcceptsReturn = true;
        this.importDraft.TextWrapping = TextWrapping.Wrap;
        this.importDraft.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        this.importDraft.Margin = new Thickness(0, 2, 0, 8);
        this.importDraft.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        AutomationProperties.SetName(this.importDraft, "Paste strictly validated JSON for an uncommitted application draft");
        this.exchangeDraft.Children.Add(this.importDraft);
        var importDraftButton = new Button
        {
            Content = "Import pasted JSON (session draft only)",
            MinWidth = 275,
            FontSize = 13,
            HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 2, 0, 10),
        };
        AutomationProperties.SetName(importDraftButton, "Validate and import pasted application settings into the current session draft only");
        importDraftButton.Click += (_, _) => this.TryImportDraft(this.importDraft.Text);
        this.exchangeDraft.Children.Add(importDraftButton);
        var reset = new Button
        {
            Content = "Reset application draft (not Windows)",
            MinWidth = 250,
            FontSize = 13,
            HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 3, 0, 10),
        };
        AutomationProperties.SetName(reset, "Restore default uncommitted app preferences only");
        reset.Click += (_, _) => this.ResetDraft();
        this.exchangeDraft.Children.Add(reset);

        this.behaviorDraft.Children.Insert(0, Line("Behavior — session-only startup preferences", 16));
        this.assessmentDraft.Children.Insert(0, Line("Read-only Assessment / Execution — not engineering workers", 16));
        this.exchangeDraft.Children.Insert(0, Line("General / Advanced — validated inert JSON and app-draft reset", 16));
        this.categoryExplanation.TextWrapping = TextWrapping.Wrap;
        this.categoryExplanation.FontSize = 14;
        this.categoryExplanation.Margin = new Thickness(0, 10, 0, 12);
        this.categoryExplanation.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        AutomationProperties.SetName(
            this.categoryExplanation,
            "Unavailable Settings features are displayed with a non-authorizing explanation");
        this.draftControls.Children.Add(this.appearanceDraft);
        this.draftControls.Children.Add(this.behaviorDraft);
        this.draftControls.Children.Add(this.assessmentDraft);
        this.draftControls.Children.Add(this.reportingDraft);
        this.draftControls.Children.Add(this.exchangeDraft);
        this.draftControls.Children.Add(this.categoryExplanation);

        this.inventoryPanel.Visibility = Visibility.Collapsed;
    }

    private void ConfigureSourceBoundCatalogInventory(StackPanel editor)
    {
        this.inventoryPanel.Children.Add(Line("Original 342-control catalog — uninspected", 16));
        this.inventoryPanel.Children.Add(Line(
            "Every observation is Unknown. This is not a compliance grade or a Windows scan.", 13));
        this.inventorySearch.MaxLength = 80;
        this.inventorySearch.Height = 34;
        this.inventorySearch.FontSize = 13;
        this.inventorySearch.Margin = new Thickness(0, 5, 0, 9);
        this.inventorySearch.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        AutomationProperties.SetName(this.inventorySearch, "Search original control ID or title");
        this.inventorySearch.TextChanged += (_, _) => this.RefreshInventory();
        this.inventoryPanel.Children.Add(this.inventorySearch);
        this.inventoryCount.FontSize = 13;
        this.inventoryCount.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        this.inventoryPanel.Children.Add(this.inventoryCount);

        var columnsView = new GridView();
        columnsView.Columns.Add(new GridViewColumn
        {
            Header = "ID",
            Width = 84,
            DisplayMemberBinding = new Binding(nameof(ReadOnlyAssessmentReportRow.Id)),
        });
        columnsView.Columns.Add(new GridViewColumn
        {
            Header = "Original rule name",
            Width = 410,
            DisplayMemberBinding = new Binding(nameof(ReadOnlyAssessmentReportRow.Label)),
        });
        columnsView.Columns.Add(new GridViewColumn
        {
            Header = "Status",
            Width = 105,
            DisplayMemberBinding = new Binding(nameof(ReadOnlyAssessmentReportRow.ObservationState)),
        });
        this.inventoryRows.View = columnsView;
        this.inventoryRows.Height = 330;
        this.inventoryRows.FontSize = 13;
        this.inventoryRows.SetResourceReference(Control.BackgroundProperty, "Indigo.PanelBackground");
        this.inventoryRows.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        this.inventoryRows.SetResourceReference(Control.BorderBrushProperty, "Indigo.PanelOutline");
        VirtualizingStackPanel.SetIsVirtualizing(this.inventoryRows, true);
        VirtualizingStackPanel.SetVirtualizationMode(this.inventoryRows, VirtualizationMode.Recycling);
        AutomationProperties.SetName(this.inventoryRows, "Read-only original catalog rules — Unknown");
        this.inventoryPanel.Children.Add(this.inventoryRows);
        editor.Children.Add(this.inventoryPanel);
        this.RefreshInventory();
    }

    private void ConfigureEditorStatusAndPreview(StackPanel editor)
    {
        this.status.TextWrapping = TextWrapping.Wrap;
        this.status.FontSize = 13;
        this.status.Margin = new Thickness(0, 10, 0, 8);
        this.status.SetResourceReference(TextBlock.ForegroundProperty, "Indigo.StatusPending");
        editor.Children.Add(this.status);
        this.preview.IsReadOnly = true;
        this.preview.FontSize = 13;
        this.preview.SetResourceReference(Control.ForegroundProperty, "Indigo.TextPrimary");
        this.preview.AcceptsReturn = true;
        this.preview.TextWrapping = TextWrapping.Wrap;
        this.preview.Height = 155;
        this.preview.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
        AutomationProperties.SetName(this.preview, "Strictly validated inert preferences JSON");
        editor.Children.Add(this.preview);
    }

    private void RefreshInventory()
    {
        this.visibleInventory = ReadOnlyCatalogInventorySearch.Filter(
            this.reportCatalog, this.inventorySearch.Text);
        this.inventoryRows.ItemsSource = this.visibleInventory;
        this.inventoryCount.Text = this.visibleInventory.Count.ToString(CultureInfo.InvariantCulture) +
            " of " + this.reportCatalog.Count.ToString(CultureInfo.InvariantCulture) +
            " original controls; every value Unknown.";
    }

    private void UpdateStatus()
    {
        string category = this.CurrentCategory ?? "Unknown";
        bool reporting = string.Equals(category, "Reporting", StringComparison.Ordinal);
        bool storage = string.Equals(category, "Storage", StringComparison.Ordinal);
        bool general = string.Equals(category, "General", StringComparison.Ordinal);
        bool appearance = string.Equals(category, "Appearance", StringComparison.Ordinal);
        bool behavior = string.Equals(category, "Behavior", StringComparison.Ordinal);
        bool execution = string.Equals(category, "Assessment/Execution", StringComparison.Ordinal);
        bool advanced = string.Equals(category, "Advanced", StringComparison.Ordinal);
        bool about = string.Equals(category, "About", StringComparison.Ordinal);
        bool help = string.Equals(category, "Help", StringComparison.Ordinal);
        bool security = string.Equals(category, "Security", StringComparison.Ordinal);
        bool baseline = string.Equals(category, "Baseline Sources", StringComparison.Ordinal);
        bool notifications = string.Equals(category, "Notifications", StringComparison.Ordinal);
        bool integrations = string.Equals(category, "Integrations", StringComparison.Ordinal);
        bool unsupported = !general && !appearance && !behavior && !execution &&
            !advanced && !reporting && !storage && !about && !help && !security && !baseline &&
            !notifications && !integrations;
        this.draftControls.Visibility = storage || about || help || security || baseline || notifications ||
            integrations
                ? Visibility.Collapsed
                : Visibility.Visible;
        this.UpdateReadOnlyPanels(category);

        this.appearanceDraft.Visibility = general || appearance ? Visibility.Visible : Visibility.Collapsed;
        this.behaviorDraft.Visibility = general || behavior ? Visibility.Visible : Visibility.Collapsed;
        this.assessmentDraft.Visibility = general || execution || advanced ? Visibility.Visible : Visibility.Collapsed;
        this.reportingDraft.Visibility = reporting ? Visibility.Visible : Visibility.Collapsed;
        this.exportCatalogReport.IsEnabled = reporting;
        this.exchangeDraft.Visibility = general || advanced ? Visibility.Visible : Visibility.Collapsed;
        this.categoryExplanation.Visibility = unsupported ? Visibility.Visible : Visibility.Collapsed;
        this.categoryExplanation.Text = unsupported
            ? category + ": this page remains visible, but the required qualified native backend is not available. " +
              "No setting or security-policy operation is activated."
            : string.Empty;
        this.storagePanel.Visibility = storage ? Visibility.Visible : Visibility.Collapsed;
        this.storageReview.IsEnabled = storage;
        this.cryptoReview.IsEnabled = storage;
        this.inventoryPanel.Visibility = reporting ? Visibility.Visible : Visibility.Collapsed;
        this.preview.Visibility = general || reporting || advanced ? Visibility.Visible : Visibility.Collapsed;
        this.status.Text = category switch
        {
            "Security" => "Verified original 342-control inventory and optional read-only service indicators; effective compliance Unknown, policy operations remain denied.",
            "Baseline Sources" => "Original 342-control references and four authoritative source gaps; independent approval pending, imports and policy operations remain denied.",
            "Notifications" => "Original 342-control notification denial and optional read-only event log counts; transport and scheduling remain disabled.",
            "Integrations" => "Actual native local runtime prerequisites only; external credentials, authentication and data transfers remain blocked.",
            "Storage" => "Inspect the three existing preference custody artifacts without writing; persistent Save, protected recovery and migration remain disabled.",
            "Reporting" => "Source-bound Unknown-only catalog inventory; no compliance verdict or export file.",
            "Advanced" => "Native read-only assessment concurrency is separate from the 12-worker engineering controller.",
            "About" => "Observed native process, runtime and original controls only; production approval and policy authority unavailable.",
            "Help" => "Digest-verified embedded offline guide and 342 rule articles; informational only, compliance Unknown, Apply and Reset blocked.",
            _ => category + ": in-memory settings preview only; no persistence or policy changes.",
        };
    }

    /// <summary>Retains the original source-only panel refresh order, with no policy activation.</summary>
    /// <param name="category">The currently selected settings category.</param>
    private void UpdateReadOnlyPanels(string category)
    {
        bool integrations = string.Equals(category, "Integrations", StringComparison.Ordinal);
        bool notifications = string.Equals(category, "Notifications", StringComparison.Ordinal);
        bool baseline = string.Equals(category, "Baseline Sources", StringComparison.Ordinal);
        bool security = string.Equals(category, "Security", StringComparison.Ordinal);
        bool help = string.Equals(category, "Help", StringComparison.Ordinal);
        bool about = string.Equals(category, "About", StringComparison.Ordinal);

        this.integrationsPanel.Visibility = integrations ? Visibility.Visible : Visibility.Collapsed;
        this.integrationsRefresh.IsEnabled = integrations;
        if (integrations)
        {
            this.RefreshIntegrationsSource();
        }

        this.notificationsPanel.Visibility = notifications ? Visibility.Visible : Visibility.Collapsed;
        this.notificationsInspect.IsEnabled = notifications;
        if (notifications)
        {
            this.RefreshNotificationsSource();
        }

        this.baselinePanel.Visibility = baseline ? Visibility.Visible : Visibility.Collapsed;
        this.baselineRefresh.IsEnabled = baseline;
        if (baseline)
        {
            this.RefreshBaselineSources();
        }

        this.securityPanel.Visibility = security ? Visibility.Visible : Visibility.Collapsed;
        this.securityObserve.IsEnabled = security;
        if (security)
        {
            this.RefreshSecuritySource();
        }

        this.helpPanel.Visibility = help ? Visibility.Visible : Visibility.Collapsed;
        this.helpRefresh.IsEnabled = help;
        if (help)
        {
            this.RefreshHelpReview();
        }

        this.aboutPanel.Visibility = about ? Visibility.Visible : Visibility.Collapsed;
        this.aboutRefresh.IsEnabled = about;
        if (about)
        {
            this.RefreshAboutReview();
        }
    }

    private bool ValidatePreview()
    {
        try
        {
            this.preview.Text = ApplicationPreferencePreviewCodec.Export(this.PreviewDraft());
            this.status.Text = "Validated session-only preference draft. No files or Windows policy changes.";
            return true;
        }
        catch (InvalidDataException)
        {
            this.preview.Text = string.Empty;
            this.status.Text = "Rejected invalid or unsupported application setting.";
            return false;
        }
    }
}
