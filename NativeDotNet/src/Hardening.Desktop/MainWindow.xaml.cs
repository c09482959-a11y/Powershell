// <copyright file="MainWindow.xaml.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>
namespace Hardening.Desktop;

using System.ComponentModel;

using System.IO;

using System.Windows;

using System.Windows.Controls;

using System.Windows.Data;

/// <summary>Hosts the read-only catalog preview, navigation and offline help workflows.</summary>
internal sealed partial class MainWindow
{
    private static readonly string[] WpfSourceProofCciIdentifiers = ["CCI-000366"];
    private static readonly string[] WpfSourceProofVulnerabilityIds = ["V-123"];

    private readonly RuleHelp help = RuleHelp.LoadEmbedded();

    private readonly IReadOnlyList<CatalogEntry> records;

    private readonly HashSet<string> sessionFavorites = new(StringComparer.Ordinal);

    private readonly List<PreviewRow> rows;

    private readonly ICollectionView view;

    private readonly int build = Environment.OSVersion.Version.Build;

    private IReadOnlySet<string>? navigationIds;

    private CancellationTokenSource? activeRefresh;

    private bool updatingPreset;

    private string presetLabel = "Custom";

    private ApplicationPreferencePreview sessionSettings = ApplicationPreferencePreviewCodec.Defaults();

    /// <summary>Initializes a new instance of the <see cref="MainWindow"/> class with preview rows and selection and navigation bindings.</summary>
    /// <param name="catalog">The admitted catalog records.</param>
    public MainWindow(IReadOnlyList<CatalogEntry> catalog)
    {
        this.records = catalog;

        this.rows = this.records.Select(r => new PreviewRow(r, this.build)).ToList();

        this.view = CollectionViewSource.GetDefaultView(this.rows);

        this.InitializeComponent();

        this.ThemeChoiceBox.SelectedIndex = 0;

        this.IndigoNavigation.SelectedIndex = 3;

        this.Closing += (_, _) => this.activeRefresh?.Cancel();

        this.RowsGrid.ItemsSource = this.view;

        this.RowsGrid.SelectionChanged += (_, _) => this.UpdateHelp();

        this.UpdateHelp();

        this.BuildNavigation();

        this.NavigationTree.SelectedItemChanged += (_, _) => this.ApplyNavigation();

        this.ConfigurePreviewEventHandlers();

        this.UpdateStatus();
    }

    /// <summary>Qualifies both appearance palettes and the disabled privileged-action invariant.</summary>
    internal void CheckAppearanceThemes()
    {
        if (this.ThemeChoiceBox.Items.Count != 2 ||

            this.ThemeChoiceBox.Items[0] is not ComboBoxItem { Content: "Refined Indigo" } ||

            this.ThemeChoiceBox.Items[1] is not ComboBoxItem { Content: "Enterprise Light" } ||

            this.ThemeChoiceBox.SelectedIndex != 0)
        {
            throw new InvalidOperationException("WPF appearance choices are missing or reordered.");
        }

        int page = this.IndigoNavigation.SelectedIndex;

        this.ThemeChoiceBox.SelectedIndex = 1;

        if (this.TryFindResource("Indigo.WindowBackground") is not System.Windows.Media.SolidColorBrush light ||

            light.Color != System.Windows.Media.Color.FromRgb(0xF6, 0xF8, 0xFD) ||

            this.ApplyBlockedButton.IsEnabled || this.ResetBlockedButton.IsEnabled ||

            this.MicrosoftImportBlockedButton.IsEnabled || this.CisImportBlockedButton.IsEnabled ||

            this.StigImportBlockedButton.IsEnabled || this.IndigoNavigation.SelectedIndex != page)
        {
            throw new InvalidOperationException("Enterprise Light palette or policy-denial contract failed.");
        }

        this.ThemeChoiceBox.SelectedIndex = 0;

        if (this.TryFindResource("Indigo.WindowBackground") is not System.Windows.Media.SolidColorBrush indigo ||

            indigo.Color != System.Windows.Media.Color.FromRgb(0x0D, 0x10, 0x30) ||

            this.ApplyBlockedButton.IsEnabled || this.ResetBlockedButton.IsEnabled ||

            this.IndigoNavigation.SelectedIndex != page)
        {
            throw new InvalidOperationException("Refined Indigo restoration or policy-denial contract failed.");
        }
    }

    /// <summary>Exercises all 20 native WPF navigation pages and the fail-closed pending surface.</summary>
    internal void CheckIndigoNavigationShell()
    {
        if (this.IndigoNavigation.Items.Count != 20)
        {
            throw new InvalidOperationException("Refined Indigo navigation does not contain the required pages.");
        }

        string[] expectedProfiles = ["ASD", "Microsoft", "CIS", "STIG", "Maximum", "Medium", "Minimum", "Custom"];

        if (this.PresetBox.Items.Count != expectedProfiles.Length ||

            this.MicrosoftImportBlockedButton.IsEnabled ||

            this.CisImportBlockedButton.IsEnabled ||

            this.StigImportBlockedButton.IsEnabled)
        {
            throw new InvalidOperationException("Baseline/profile menu or disabled import safety contract failed.");
        }

        for (int i = 0; i < expectedProfiles.Length; i++)
        {
            if (this.PresetBox.Items[i] is not ComboBoxItem profile ||

                !string.Equals(profile.Content as string, expectedProfiles[i], StringComparison.Ordinal) ||

                (i < 4 && profile.IsEnabled))
            {
                throw new InvalidOperationException("Unqualified baselines were reordered or enabled.");
            }
        }

        for (int i = 0; i < this.IndigoNavigation.Items.Count; i++)
        {
            this.IndigoNavigation.SelectedIndex = i;

            this.VerifyIndigoPageVisualAndControlContracts(i);
        }

        this.IndigoNavigation.SelectedIndex = 3;
    }

    // Compiled WPF construction and selection smoke test, without displaying a window or scanning.

    /// <summary>Checks compiled WPF construction and article bindings without showing the window or scanning live policy.</summary>
    internal void CheckPreviewUi()
    {
        this.VerifySettingsPreview();

        VerifyDisaStigPreview();

        VerifyAppLockerCopiedPreview();

        VerifyCopiedCodeIntegrityEventPreview();

        VerifyCopiedCodeIntegrityEventDeltaPreview();

        ReadOnlyWdacXmlCandidate wdacCandidate = VerifyWdacCopiedFileRulePreview();

        VerifyWdacCopiedDeltaPreview();

        VerifyWdacAttributeDeltaPreview();

        VerifyWdacSignerReferencePreview();

        VerifyWdacOptionSourcePreview();

        VerifyWdacSchemaSourcePreview(wdacCandidate);

        VerifyMicrosoftAuditDeltaPreview();

        VerifyMicrosoftGpoRegistrySourcePreview();

        VerifyMicrosoftGpoSecurityInfPreview();

        static void Require(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }
        }

        this.VerifySyntheticUiErrorDelivery(Require);
        this.VerifyPreviewColumnsAndHelp(Require);
        this.VerifyCompletedReadOnlyRefresh(Require);
    }

    private static (ReadOnlyWdacXmlCandidate Candidate, WdacSchemaAssessment? Schema) InspectCopiedWdacSourceBytes(string fileName)
    {
        var snapshot = HandleFileInspection.ReadBounded(
            fileName, 1_000_000, requireProtectedAcl: false);

        ReadOnlyWdacXmlCandidate candidate = ReadOnlyWdacXmlPreview.Parse(snapshot.Content);

        WdacSchemaAssessment? evidence = null;

        try
        {
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

            if (!string.IsNullOrWhiteSpace(windows))
            {
                string path = Path.Combine(windows, "schemas", "CodeIntegrity", "cipolicy.xsd");

                var schemaSnapshot = HandleFileInspection.ReadBounded(
                    path, 128_000, requireProtectedAcl: false);

                evidence = ReadOnlyWdacSchemaAssessment.Inspect(
                    snapshot.Content, schemaSnapshot.Content);
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or

            UnauthorizedAccessException or ArgumentException or

            System.Security.SecurityException or Win32Exception)
        {
            // Missing or rejected local XSD cannot authorize Windows policy changes.
        }

        return (Candidate: candidate, Schema: evidence);
    }

    private static MicrosoftGpoAuditDeltaPreview CompareCopiedMicrosoftAuditBytes(string priorFile, string nextFile)
    {
        var before = HandleFileInspection.ReadBounded(
            priorFile, 750000, requireProtectedAcl: false);

        var after = HandleFileInspection.ReadBounded(
            nextFile, 750000, requireProtectedAcl: false);

        var previous = ReadOnlyMicrosoftAuditCsvBytes.Parse(before.Content);

        var next = ReadOnlyMicrosoftAuditCsvBytes.Parse(after.Content);

        return ReadOnlyMicrosoftGpoAuditDelta.Compare(previous, next);
    }

    /// <summary>Renders mandatory preflight blockers in the read-only preview independently of optional selection cautions.</summary>
    /// <param name="preview">The immutable read-only preview and preflight evidence.</param>
    /// <returns>The visibly labeled read-only dialog contents.</returns>
    private static string CreatePreviewReport(SelectionPreview preview)
    {
        ArgumentNullException.ThrowIfNull(preview);

        return "Read-only REV008 preview. Managed policy IDs and pending operations are unverified; Apply Hardening and Reset to Windows Defaults remain blocked. Reset is not restoration of previous custom settings." + Environment.NewLine +

            "Exploit XML remains independent. Selected: " + preview.Items.Count.ToString(System.Globalization.CultureInfo.CurrentCulture) + Environment.NewLine + Environment.NewLine +

            "Mandatory preflight blockers:" + Environment.NewLine + string.Join(Environment.NewLine, preview.Blockers) + Environment.NewLine + Environment.NewLine +

            "Selection cautions:" + Environment.NewLine + string.Join(Environment.NewLine, preview.Warnings) + Environment.NewLine + Environment.NewLine +

            string.Join(Environment.NewLine, preview.Items.Select(r => $"{r.Id} {r.Label} [{r.Status}] Current: {r.Current}; Desired: {r.Desired}"));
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

    private static void VerifySettingsStorageCustody(ApplicationSettingsDraftWindow settingsProbe)
    {
        if (settingsProbe.CategoryCount != 13 || !string.Equals(settingsProbe.CurrentCategory, "General", StringComparison.Ordinal) ||

            settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException("REV018 category navigation or session draft contract failed.");
        }

        // Validate all 13 independently routed GUI categories before security-storage checks.
        settingsProbe.VerifyCategoryRouting();
        settingsProbe.SelectCategory("About");
        if (!settingsProbe.AboutReviewEnabled ||
            !settingsProbe.AboutReviewStatus.Contains("Original security controls=342", StringComparison.Ordinal) ||
            !settingsProbe.AboutReviewStatus.Contains("not a signed or qualified production installer", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled || settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException("Native source-backed About or no-Apply/Save contract failed.");
        }

        settingsProbe.SelectCategory("Help");
        if (!settingsProbe.HelpReviewEnabled ||
            !settingsProbe.HelpReviewStatus.Contains("Digest-verified original help articles=342", StringComparison.Ordinal) ||
            !settingsProbe.HelpReviewStatus.Contains("Effective compliance: Unknown", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled || settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException("Native offline Help evidence, 342 articles or no-Apply/Save boundary failed.");
        }

        // Security self-check verifies real original controls without reading host services.
        settingsProbe.SelectCategory("Security");
        if (!settingsProbe.SecurityReviewEnabled ||
            !settingsProbe.SecurityReviewStatus.Contains("Original security controls=342", StringComparison.Ordinal) ||
            !settingsProbe.SecurityReviewStatus.Contains("Unknown (not requested)", StringComparison.Ordinal) ||
            !settingsProbe.SecurityReviewStatus.Contains("Apply, Reset to Windows Defaults", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled || settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException(
                "Native Security source evidence or no-policy-action boundary failed.");
        }

        // Baseline Sources displays actual original catalog provenance; no official package is approved.
        settingsProbe.SelectCategory("Baseline Sources");
        if (!settingsProbe.BaselineSourcesReviewEnabled ||
            !settingsProbe.BaselineSourcesReviewStatus.Contains("Original security controls=342", StringComparison.Ordinal) ||
            !settingsProbe.BaselineSourcesReviewStatus.Contains("ASD hardening guidance", StringComparison.Ordinal) ||
            !settingsProbe.BaselineSourcesReviewStatus.Contains("Microsoft Security Baselines", StringComparison.Ordinal) ||
            !settingsProbe.BaselineSourcesReviewStatus.Contains("CIS Windows 11 Benchmark", StringComparison.Ordinal) ||
            !settingsProbe.BaselineSourcesReviewStatus.Contains("DISA STIG Windows 11", StringComparison.Ordinal) ||
            !settingsProbe.BaselineSourcesReviewStatus.Contains("Effective compliance: Unknown", StringComparison.Ordinal) ||
            !settingsProbe.BaselineSourcesReviewStatus.Contains("persistent Save remain blocked", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled || settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException(
                "Native Baseline Sources failed source provenance or four-source no-import contract.");
        }

        // Offline Notifications page qualification must not access host logs or enable delivery.
        settingsProbe.SelectCategory("Notifications");
        if (!settingsProbe.NotificationsReviewEnabled ||
            !settingsProbe.NotificationsReviewStatus.Contains("Original security controls=342", StringComparison.Ordinal) ||
            !settingsProbe.NotificationsReviewStatus.Contains("Event Logs: Unknown (not requested)", StringComparison.Ordinal) ||
            !settingsProbe.NotificationsReviewStatus.Contains("Notification transport enabled: No", StringComparison.Ordinal) ||
            !settingsProbe.NotificationsReviewStatus.Contains("host compliance: Unknown", StringComparison.Ordinal) ||
            !settingsProbe.NotificationsReviewStatus.Contains("Persistent Save, notification emission", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled || settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException(
                "Native Notifications no-delivery or no-policy offline contract failed.");
        }

        // Native Integrations self-check is local-only: no connector calls, tokens or network access.
        settingsProbe.SelectCategory("Integrations");
        if (!settingsProbe.IntegrationsReviewEnabled ||
            !settingsProbe.IntegrationsReviewStatus.Contains("Original security controls=342", StringComparison.Ordinal) ||
            !settingsProbe.IntegrationsReviewStatus.Contains("External integrations: Not configured", StringComparison.Ordinal) ||
            !settingsProbe.IntegrationsReviewStatus.Contains("Credentials, tokens, browser sessions", StringComparison.Ordinal) ||
            !settingsProbe.IntegrationsReviewStatus.Contains("credential activation: Disabled", StringComparison.Ordinal) ||
            !settingsProbe.IntegrationsReviewStatus.Contains("effective compliance Unknown", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled || settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException(
                "Native Integrations local-only no-secrets no-connector contract failed.");
        }

        // Existing settings custody preflight never promotes read-only ACLs to Save authority.
        settingsProbe.SelectCategory("Storage");
        if (!settingsProbe.StorageReviewEnabled || settingsProbe.PersistentSaveEnabled)
        {
            throw new InvalidOperationException(
                "Storage preflight availability or persistent Save-denial contract failed.");
        }

        var acceptedPreferenceAcl = new AclAssessment(true, "Protected user, SYSTEM, Administrators.");
        settingsProbe.DisplayStorageReadiness(UserPreferenceStorageReadiness.Evaluate(
            acceptedPreferenceAcl, acceptedPreferenceAcl, acceptedPreferenceAcl));
        if (!settingsProbe.StorageReviewStatus.Contains(
                "Persistent Save, migration", StringComparison.Ordinal) ||
            !settingsProbe.StorageReviewStatus.Contains(
                "not as a protected atomic transaction", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled)
        {
            throw new InvalidOperationException(
                "Three individually accepted settings ACLs improperly authorized disk Save.");
        }

        settingsProbe.DisplayStorageReadiness(
            new PreferenceStorageReadinessReport(true, true, "Save is approved"));
        if (!settingsProbe.StorageReviewStatus.Contains(
                "fail-open evidence was rejected", StringComparison.Ordinal) ||
            settingsProbe.StorageReviewStatus.Contains("Save is approved", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled)
        {
            throw new InvalidOperationException(
                "Fail-open current-user preferences authority bypassed native Settings UI.");
        }
    }

    private static void VerifySettingsCryptoCustody(ApplicationSettingsDraftWindow settingsProbe)
    {
        if (!settingsProbe.CryptoReviewEnabled || settingsProbe.PersistentSaveEnabled)
        {
            throw new InvalidOperationException(
                "Memory-only DPAPI diagnostic is unavailable or enabled persistent Save.");
        }

        settingsProbe.DisplayCryptoReadiness(
            new PreferenceCryptoDiagnosticReport(true, true, true, true, false));
        if (!settingsProbe.CryptoReviewStatus.Contains(
                "three negative checks passed", StringComparison.Ordinal) ||
            !settingsProbe.CryptoReviewStatus.Contains(
                "never permits Settings Save", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled)
        {
            throw new InvalidOperationException(
                "Positive current-user DPAPI diagnostic unexpectedly promoted storage authority.");
        }

        settingsProbe.DisplayCryptoReadiness(
            new PreferenceCryptoDiagnosticReport(true, true, true, true, true));
        if (!settingsProbe.CryptoReviewStatus.Contains(
                "No qualifying", StringComparison.Ordinal) ||
            settingsProbe.CryptoReviewStatus.Contains(
                "three negative checks passed", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled)
        {
            throw new InvalidOperationException(
                "Forged DPAPI diagnostic improperly authorized Settings Save.");
        }

        settingsProbe.DisplayCryptoReadiness(
            new PreferenceCryptoDiagnosticReport(true, true, false, true, false));
        if (!settingsProbe.CryptoReviewStatus.Contains(
                "checks failed", StringComparison.Ordinal) ||
            settingsProbe.PersistentSaveEnabled)
        {
            throw new InvalidOperationException(
                "DPAPI wrapped-key tamper result failed to reject native Settings readiness.");
        }

        settingsProbe.SelectCategory("General");
        if (settingsProbe.StorageReviewEnabled || settingsProbe.CryptoReviewEnabled ||
            settingsProbe.PersistentSaveEnabled)
        {
            throw new InvalidOperationException(
                "Current-user storage review escaped its Settings category.");
        }
    }

    private static void VerifySettingsDraftImportValidation(ApplicationSettingsDraftWindow settingsProbe)
    {
        settingsProbe.SelectCategory("Appearance");

        settingsProbe.SelectTheme("Enterprise Light");

        if (!string.Equals(settingsProbe.PreviewDraft().Theme, "Enterprise Light", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("REV018 appearance draft or safe enum binding failed.");
        }

        // Strict pasted JSON must update ONLY the uncommitted in-memory settings draft.
        var importedSettings = ApplicationPreferencePreviewCodec.Defaults() with
        {
            Theme = "Enterprise Light",
            Density = "Compact",
            AssessmentTimeoutSeconds = 75,
            MaxParallelAssessments = 3,
            ReducedMotion = true,
        };

        string jsonDraft = ApplicationPreferencePreviewCodec.Export(importedSettings);

        if (!settingsProbe.TryImportDraft(jsonDraft) ||

            settingsProbe.PreviewDraft() != importedSettings ||

            settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException("REV018 validated session-only settings JSON import failed.");
        }

        string disallowed = jsonDraft.Replace(
            "\"reportFormat\": \"HTML\"",
            "\"reportFormat\": \"PowerShell\"",
            StringComparison.Ordinal);

        if (string.Equals(disallowed, jsonDraft, StringComparison.Ordinal) || settingsProbe.TryImportDraft(disallowed) ||

            settingsProbe.PreviewDraft() != importedSettings ||

            settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException("REV018 invalid JSON must leave the current draft unchanged.");
        }

        string duplicated = jsonDraft.Replace(
            "\"theme\":",
            "\"theme\":\"Refined Indigo\",\"theme\":",
            StringComparison.Ordinal);

        if (string.Equals(duplicated, jsonDraft, StringComparison.Ordinal) || settingsProbe.TryImportDraft(duplicated) ||

            settingsProbe.PreviewDraft() != importedSettings)
        {
            throw new InvalidOperationException("REV018 duplicated JSON property was not rejected.");
        }
    }

    private static DisaStigXccdfSnapshot CreateDisaStigPreviewFixture()
    {
        // Exercise copied-source browse/search/denial without displaying a window or writing Windows policy.
        var previewFixture = new DisaStigXccdfSnapshot(
            "Microsoft_Windows_11_STIG",
            "2",
            "2026-09-01",
            new[]
            {
                new DisaStigSourceRule(
                    "V-123",
                    "SV-123r9_rule",
                    "WN11-00-123",
                    "high",
                    "Sample high source",
                    "Read copied source",
                    "No policy change")
                {
                    SourceGroupTitle = "SRG-example", CciIdentifiers = WpfSourceProofCciIdentifiers,
                },
                new DisaStigSourceRule(
                    "V-456",
                    "SV-456r9_rule",
                    "WN11-00-456",
                    "medium",
                    "Sample medium source",
                    "Read second source",
                    "No policy change"),
            },
            new[]
            {
                new DisaStigSourceProfile("MAC-1_Public", 1, 0)
                {
                    SelectedVulnerabilityIds = WpfSourceProofVulnerabilityIds,
                },
            });

        return previewFixture;
    }

    private static void VerifyDisaStigPreview()
    {
        DisaStigXccdfSnapshot previewFixture = CreateDisaStigPreviewFixture();
        var sourceInspector = new DisaStigSourceWindow(previewFixture);

        try
        {
            if (sourceInspector.VisibleCount != 2 || !string.Equals(sourceInspector.SelectedSourceId, "V-123", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied DISA source viewer startup contract failed.");
            }

            sourceInspector.SearchFor("V-456");

            if (sourceInspector.VisibleCount != 1 || !string.Equals(sourceInspector.SelectedSourceId, "V-456", StringComparison.Ordinal) ||

                !sourceInspector.VisibleDetails.Contains("Read second source", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied DISA source rule detail/search contract failed.");
            }

            sourceInspector.SearchFor(string.Empty);

            sourceInspector.FilterSeverity("High");

            if (sourceInspector.VisibleCount != 1 || !string.Equals(sourceInspector.SelectedSourceId, "V-123", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied DISA severity filtering failed.");
            }

            sourceInspector.FilterSeverity("All");

            sourceInspector.FilterProfile("MAC-1_Public");

            if (sourceInspector.VisibleCount != 1 || !string.Equals(sourceInspector.SelectedSourceId, "V-123", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied DISA profile membership filtering failed.");
            }

            sourceInspector.SearchFor("V-456");

            if (sourceInspector.VisibleCount != 0)
            {
                throw new InvalidOperationException("Copied DISA nonmember rule not excluded.");
            }
        }
        finally
        {
            sourceInspector.Close();
        }
    }

    private static void VerifyAppLockerCopiedPreview()
    {
        // Copied AppLocker rules must remain searchable source evidence without deployment authority.
        string appLockerFixture =

            "<AppLockerPolicy Version=\"1\"><RuleCollection Type=\"Exe\" EnforcementMode=\"AuditOnly\">" +

            "<FilePathRule Id=\"11111111-1111-4111-8111-111111111111\" Action=\"Allow\" />" +

            "<FileHashRule Id=\"22222222-2222-4222-8222-222222222222\" Action=\"Deny\" />" +

            "</RuleCollection></AppLockerPolicy>";

        var appLockerSource = ReadOnlyAppLockerXmlPreview.Parse(
            System.Text.Encoding.UTF8.GetBytes(appLockerFixture));

        var appLockerViewer = new AppLockerSourceWindow(appLockerSource);

        try
        {
            if (appLockerViewer.VisibleCount != 2 ||

                !string.Equals(appLockerViewer.SelectedRuleId, "11111111-1111-4111-8111-111111111111", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied AppLocker rule browser lost original source rows.");
            }

            appLockerViewer.FilterAction("Deny");

            if (appLockerViewer.VisibleCount != 1 ||

                !string.Equals(appLockerViewer.SelectedRuleId, "22222222-2222-4222-8222-222222222222", StringComparison.Ordinal) ||

                !appLockerViewer.VisibleDetails.Contains("Unknown", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Copied AppLocker action filtering or non-authority status failed.");
            }

            appLockerViewer.SearchFor("not-a-real-source-rule");

            if (appLockerViewer.VisibleCount != 0)
            {
                throw new InvalidOperationException("Copied AppLocker browser fabricated a rule.");
            }

            appLockerViewer.SearchFor(string.Empty);

            appLockerViewer.FilterAction("All actions");

            appLockerViewer.FilterCategory("Exe");

            if (appLockerViewer.VisibleCount != 2)
            {
                throw new InvalidOperationException("Copied AppLocker category filtering failed.");
            }
        }
        finally
        {
            appLockerViewer.Close();
        }
    }

    private static ReadOnlyWdacXmlCandidate VerifyWdacCopiedFileRulePreview()
    {
        // WDAC copied file rules are browsable only; no Apply or effective-state authority.
        const string wdacFixture = "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\">" +

            "<PolicyID>{11111111-1111-4111-8111-111111111111}</PolicyID>" +

            "<FileRules><Allow ID=\"ID_ALLOW_A\"/><Deny ID=\"ID_DENY_B\"/>" +

            "<FileAttrib ID=\"ID_ATTR_C\"/></FileRules></SiPolicy>";

        var wdacCandidate = ReadOnlyWdacXmlPreview.Parse(
            System.Text.Encoding.UTF8.GetBytes(wdacFixture));

        var wdacWindow = new WdacFileRuleSourceWindow(wdacCandidate);

        try
        {
            if (wdacWindow.VisibleCount != 3 ||

                !string.Equals(wdacWindow.SelectedRuleId, "ID_ALLOW_A", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("WDAC copied file-rule index failed.");
            }

            wdacWindow.FilterKind("Deny");

            if (wdacWindow.VisibleCount != 1 ||

                !string.Equals(wdacWindow.SelectedRuleId, "ID_DENY_B", StringComparison.Ordinal) ||

                !wdacWindow.VisibleDetails.Contains("Unknown", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("WDAC copied Deny rule filtering or policy denial failed.");
            }

            wdacWindow.SearchFor("missing-rule-2026");

            if (wdacWindow.VisibleCount != 0)
            {
                throw new InvalidOperationException("WDAC source rule browser fabricated an ID.");
            }

            wdacWindow.SearchFor(string.Empty);

            wdacWindow.FilterKind("All kinds");

            if (wdacWindow.VisibleCount != 3)
            {
                throw new InvalidOperationException("WDAC copied rule browser failed to restore all rows.");
            }
        }
        finally
        {
            wdacWindow.Close();
        }

        return wdacCandidate;
    }

    private static void VerifyWdacCopiedDeltaPreview()
    {
        WdacSourceDeltaPreview wdacDiff = CreateWdacCopiedComparisonFixture();

        var wdacCompareWindow = new WdacSourceDeltaWindow(wdacDiff);

        try
        {
            if (wdacCompareWindow.VisibleCount != 4 ||

                !string.Equals(wdacCompareWindow.SelectedRuleId, "ADDED", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied WDAC source comparator lost rule identities.");
            }

            wdacCompareWindow.FilterDisposition("KindChanged");

            if (wdacCompareWindow.VisibleCount != 1 ||

                !string.Equals(wdacCompareWindow.SelectedRuleId, "FLIP", StringComparison.Ordinal) ||

                !wdacCompareWindow.VisibleDetails.Contains("Unknown", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied WDAC Deny/Allow change was not visible.");
            }

            wdacCompareWindow.SearchFor("missing-source-id");

            if (wdacCompareWindow.VisibleCount != 0)
            {
                throw new InvalidOperationException("Copied WDAC comparator fabricated a source change.");
            }

            wdacCompareWindow.SearchFor(string.Empty);

            wdacCompareWindow.FilterDisposition("All differences");

            if (wdacCompareWindow.VisibleCount != 4)
            {
                throw new InvalidOperationException("Copied WDAC comparison filter did not restore all rules.");
            }
        }
        finally
        {
            wdacCompareWindow.Close();
        }
    }

    private static void VerifyWdacAttributeDeltaPreview()
    {
        // Same-kind changed copied XML must not silently appear unchanged in the native WPF comparison.
        const string wdacPreviousAttribute = "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\">" +

            "<FileRules><Allow ID=\"ATTR_A\" FileName=\"first.exe\"/></FileRules></SiPolicy>";

        const string wdacNextAttribute = "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\">" +

            "<FileRules><Allow ID=\"ATTR_A\" FileName=\"second.exe\"/></FileRules></SiPolicy>";

        var wdacAttributeDiff = ReadOnlyWdacSourceDelta.Compare(
            ReadOnlyWdacXmlPreview.Parse(System.Text.Encoding.UTF8.GetBytes(wdacPreviousAttribute)),
            ReadOnlyWdacXmlPreview.Parse(System.Text.Encoding.UTF8.GetBytes(wdacNextAttribute)));

        var wdacAttributeWindow = new WdacSourceDeltaWindow(wdacAttributeDiff);

        try
        {
            wdacAttributeWindow.FilterDisposition("SourceXmlChanged");

            if (wdacAttributeWindow.VisibleCount != 1 ||

                !string.Equals(wdacAttributeWindow.SelectedRuleId, "ATTR_A", StringComparison.Ordinal) ||

                !wdacAttributeWindow.VisibleDetails.Contains("Unknown", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Native WDAC XML attribute-change evidence missing.");
            }
        }
        finally
        {
            wdacAttributeWindow.Close();
        }
    }

    private static void VerifyWdacSignerReferencePreview()
    {
        // Copied signer references are source occurrences, not certificate trust or effective policy.
        const string signerSourceFixture =

            "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\">" +

            "<Signers><Signer ID=\"SIGNER_A\"/></Signers>" +

            "<SigningScenarios><SigningScenario><ProductSigners>" +

            "<AllowedSigners><AllowedSigner SignerId=\"SIGNER_A\"/></AllowedSigners>" +

            "<DeniedSigners><DeniedSigner SignerId=\"UNRESOLVED_B\"/></DeniedSigners>" +

            "</ProductSigners></SigningScenario></SigningScenarios></SiPolicy>";

        var signerCandidate = ReadOnlyWdacXmlPreview.Parse(
            System.Text.Encoding.UTF8.GetBytes(signerSourceFixture));

        var signerWindow = new WdacSignerSourceWindow(signerCandidate);

        try
        {
            if (signerWindow.VisibleCount != 3 || signerWindow.UnresolvedCount != 1)
            {
                throw new InvalidOperationException("Copied WDAC signer-source census lost reference records.");
            }

            signerWindow.FilterStatus("Unresolved");

            if (signerWindow.VisibleCount != 1 ||

                !string.Equals(signerWindow.SelectedSourceId, "UNRESOLVED_B", StringComparison.Ordinal) ||

                !signerWindow.VisibleDetails.Contains("Unknown", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Unresolved WDAC signer source evidence was not visible.");
            }

            signerWindow.SearchFor("missing-id-from-copied-source");

            if (signerWindow.VisibleCount != 0)
            {
                throw new InvalidOperationException("Signer-source viewer fabricated a reference.");
            }

            signerWindow.SearchFor(string.Empty);

            signerWindow.FilterStatus("All source rows");

            if (signerWindow.VisibleCount != 3)
            {
                throw new InvalidOperationException("Signer-source viewer failed to restore source records.");
            }
        }
        finally
        {
            signerWindow.Close();
        }
    }

    private static void VerifyWdacOptionSourcePreview()
    {
        // Copied Rule/Option source text and duplicate occurrence display have no policy authority.
        const string optionSourceFixture =

            "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\"><Rules>" +

            "<Rule><Option>Enabled:UMCI</Option></Rule>" +

            "<Rule><Option>Enabled:Audit Mode</Option></Rule>" +

            "<Rule><Option>enabled:umci</Option></Rule></Rules></SiPolicy>";

        var optionCandidate = ReadOnlyWdacXmlPreview.Parse(
            System.Text.Encoding.UTF8.GetBytes(optionSourceFixture));

        var optionWindow = new WdacRuleOptionSourceWindow(optionCandidate);

        try
        {
            if (optionWindow.VisibleCount != 3 || optionWindow.RepeatedOccurrenceCount != 1)
            {
                throw new InvalidOperationException("Copied WDAC option inventory lost repeated source text.");
            }

            optionWindow.FilterFor("Repeated text");

            if (optionWindow.VisibleCount != 1 ||

                !string.Equals(optionWindow.SelectedCopiedText, "enabled:umci", StringComparison.Ordinal) ||

                !optionWindow.VisibleDetails.Contains("Unknown", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Repeated copied WDAC option text was not visible.");
            }

            optionWindow.SearchFor("not-a-real-copied-rule-option");

            if (optionWindow.VisibleCount != 0)
            {
                throw new InvalidOperationException("Copied WDAC option viewer invented an option.");
            }

            optionWindow.SearchFor(string.Empty);

            optionWindow.FilterFor("All copied options");

            if (optionWindow.VisibleCount != 3)
            {
                throw new InvalidOperationException("Copied WDAC option viewer failed to restore all source text.");
            }
        }
        finally
        {
            optionWindow.Close();
        }
    }

    private static void VerifyWdacSchemaSourcePreview(ReadOnlyWdacXmlCandidate wdacCandidate)
    {
        // The UI must show copied XSD evidence without granting policy authority.
        var schemaDisplayCandidate = new WdacSchemaAssessment(
            "synthetic-source", "synthetic-schema", true, 0, 0);

        var schemaDisplay = new WdacFileRuleSourceWindow(wdacCandidate, schemaDisplayCandidate);

        try
        {
            if (!schemaDisplay.SchemaSummary.Contains("matches", StringComparison.Ordinal) ||

                !schemaDisplay.SchemaSummary.Contains("untrusted", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied WDAC schema evidence display is incomplete.");
            }
        }
        finally
        {
            schemaDisplay.Close();
        }
    }

    private static void VerifyMicrosoftAuditDeltaPreview()
    {
        MicrosoftGpoAuditDeltaPreview microsoftDelta = CreateMicrosoftAuditSourceDeltaFixture();

        var microsoftDeltaViewer = new MicrosoftAuditSourceDeltaWindow(microsoftDelta);

        try
        {
            if (microsoftDeltaViewer.VisibleCount != 3 ||

                !microsoftDeltaViewer.VisibleDetails.Contains("Unknown", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied Microsoft audit source changes are not visible.");
            }

            microsoftDeltaViewer.FilterDisposition("AddedInNext");

            if (microsoftDeltaViewer.VisibleCount != 1 ||

                microsoftDeltaViewer.SelectedSubcategoryId !=

                    Guid.Parse("33333333-3333-4333-8333-333333333333"))
            {
                throw new InvalidOperationException("Copied Microsoft audit source Added filter is invalid.");
            }

            microsoftDeltaViewer.SearchFor("no-such-audit-source-guid");

            if (microsoftDeltaViewer.VisibleCount != 0)
            {
                throw new InvalidOperationException("Copied Microsoft audit source viewer invented results.");
            }

            microsoftDeltaViewer.SearchFor(string.Empty);

            microsoftDeltaViewer.FilterDisposition("All source differences");

            if (microsoftDeltaViewer.VisibleCount != 3)
            {
                throw new InvalidOperationException("Copied Microsoft audit source viewer lost rows.");
            }
        }
        finally
        {
            microsoftDeltaViewer.Close();
        }
    }

    private static void VerifyMicrosoftGpoRegistrySourcePreview()
    {
        // Native WPF copied Microsoft GPO source inventories: no policy authority.
        var registrySample = new MicrosoftGpoRegistryPreview([
            new MicrosoftGpoRegistryCandidate(
                @"SOFTWARE\Sample", "Value", "Computer", 4, "DWORD:1", null, "Unmapped"),
            new MicrosoftGpoRegistryCandidate(
                @"SOFTWARE\Sample", "Other", "Computer", 4, "DWORD:0", null, "DesiredValueMismatch"),
        ]);
        var registryViewer = MicrosoftGpoSourceInventoryWindow.FromRegistry(registrySample);
        try
        {
            if (registryViewer.VisibleCount != 2 ||
                !registryViewer.VisibleDetails.Contains("Unknown", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied GPO Registry.pol source inventory is inaccessible.");
            }

            registryViewer.FilterDisposition("Unmapped");
            if (registryViewer.VisibleCount != 1)
            {
                throw new InvalidOperationException("Copied GPO registry disposition filter is invalid.");
            }

            registryViewer.SearchFor("no-such-GPO-source");
            if (registryViewer.VisibleCount != 0)
            {
                throw new InvalidOperationException("GPO inventory invented a source record.");
            }
        }
        finally
        {
            registryViewer.Close();
        }
    }

    private static void VerifyMicrosoftGpoSecurityInfPreview()
    {
        var securityInfSample = new MicrosoftGpoSecurityInfPreview([
            new MicrosoftGpoSecurityInfCandidate(
                "System Access", "MinimumPasswordLength", "16", "Assignment", null, "Unmapped"),
            new MicrosoftGpoSecurityInfCandidate(
                "Service General Setting",
                "SampleSvc",
                "SampleSvc,4,",
                "ServiceTuple",
                null,
                "UnsupportedServiceTuple"),
        ]);
        var securityInfViewer = MicrosoftGpoSourceInventoryWindow.FromSecurityInf(securityInfSample);
        try
        {
            if (securityInfViewer.VisibleCount != 2 ||
                !securityInfViewer.VisibleDetails.Contains("Unknown", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied GPO security INF source inventory is inaccessible.");
            }

            securityInfViewer.FilterDisposition("UnsupportedServiceTuple");
            if (securityInfViewer.VisibleCount != 1 ||
                !securityInfViewer.VisibleDetails.Contains("Unknown", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Copied security INF service tuples became trusted.");
            }
        }
        finally
        {
            securityInfViewer.Close();
        }
    }

    private static WdacSourceDeltaPreview CreateWdacCopiedComparisonFixture()
    {
        // Compare two copied WDAC XML sources without claiming local enforcement or enabling Apply.
        const string prevWdac = "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\">" +

            "<FileRules><Allow ID=\"SAME\"/><Deny ID=\"FLIP\"/><FileAttrib ID=\"REMOVED\"/>" +

            "</FileRules></SiPolicy>";

        const string nextWdacXmlSource = "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\">" +

            "<FileRules><Allow ID=\"SAME\"/><Allow ID=\"FLIP\"/><Deny ID=\"ADDED\"/>" +

            "</FileRules></SiPolicy>";

        var previousWdac = ReadOnlyWdacXmlPreview.Parse(
            System.Text.Encoding.UTF8.GetBytes(prevWdac));

        var nextWdac = ReadOnlyWdacXmlPreview.Parse(
            System.Text.Encoding.UTF8.GetBytes(nextWdacXmlSource));

        var wdacDiff = ReadOnlyWdacSourceDelta.Compare(previousWdac, nextWdac);

        return wdacDiff;
    }

    private static MicrosoftGpoAuditDeltaPreview CreateMicrosoftAuditSourceDeltaFixture()
    {
        // Copied Microsoft audit CSV source differences are not actual Windows compliance.
        var microsoftOld = new MicrosoftGpoAuditPreview([

            new MicrosoftGpoAuditCandidate(
                Guid.Parse("11111111-1111-4111-8111-111111111111"), "Audit A", "1", null, "Unmapped"),
            new MicrosoftGpoAuditCandidate(
                Guid.Parse("22222222-2222-4222-8222-222222222222"), "Audit B", "3", null, "Unmapped"),
        ]);

        var microsoftNew = new MicrosoftGpoAuditPreview([

            new MicrosoftGpoAuditCandidate(
                Guid.Parse("11111111-1111-4111-8111-111111111111"), "Audit A", "2", null, "Unmapped"),
            new MicrosoftGpoAuditCandidate(
                Guid.Parse("33333333-3333-4333-8333-333333333333"), "Audit C", "0", null, "Unmapped"),
        ]);

        MicrosoftGpoAuditDeltaPreview microsoftDelta =

            ReadOnlyMicrosoftGpoAuditDelta.Compare(microsoftOld, microsoftNew);

        if (microsoftDelta.MayApply || microsoftDelta.SourceIndependentlyVerified ||

            microsoftDelta.EffectiveComplianceKnown)
        {
            throw new InvalidOperationException("Microsoft baseline source comparison became authoritative.");
        }

        return microsoftDelta;
    }

    /// <summary>Changes native WPF appearance only, without changing the selection or policy gates.</summary>
    private void ThemeChoiceChanged(object sender, SelectionChangedEventArgs e)
    {
        ArgumentNullException.ThrowIfNull(e);

        if (sender is not ComboBox choice || choice.SelectedIndex is not (0 or 1))
        {
            throw new InvalidOperationException("Unsupported WPF appearance selection.");
        }

        ThemePalette.SetEnterpriseLight(choice.SelectedIndex == 1);
    }

    /// <summary>Validates every sorted help popup identity without weakening any assertions.</summary>
    /// <param name="require">The fail-closed source-bound UI contract assertion.</param>
    private void CheckSortedHelpPopupIdentity(Action<bool, string> require)
    {
        this.view.SortDescriptions.Add(new SortDescription("Entry.Id", ListSortDirection.Descending));

        int checkedRows = 0;

        foreach (var row in this.view.Cast<PreviewRow>().ToArray())
        {
            this.RowsGrid.SelectedItem = row;

            require(this.MoreInfoLink.IsEnabled && string.Equals(this.SelectedArticle()?.Id, row.Entry.Id, StringComparison.Ordinal), "sorted help identity");

            var popup = this.CreateSelectedHelp(setOwner: false);

            require(
                popup is not null && string.Equals(popup.Title, row.Entry.Id + " — " + row.Entry.Label, StringComparison.Ordinal) &&

string.Equals(popup.ArticleText, this.help.Find(row.Entry.Id)!.Article, StringComparison.Ordinal) && popup.WindowStartupLocation == WindowStartupLocation.CenterOwner,
                "exact popup binding");

            popup!.Close();

            checkedRows++;
        }

        require(checkedRows == this.records.Count, "all sorted popup identities");
    }

    /// <summary>Updates final-page presentation without granting unqualified controls any authority.</summary>
    private void ConfigurePreviewEventHandlers()
    {
        this.PresetBox.SelectionChanged += (_, _) =>
        {
            if (!this.updatingPreset)
            {
                switch (this.PresetBox.SelectedIndex)
                {
                    case 4:

                        this.SetPreset(Preset.Maximal);

                        break;

                    case 5:

                        this.SetPreset(Preset.Medium);

                        break;

                    case 6:

                        this.SetPreset(Preset.Minimum);

                        break;
                }
            }
        };

        foreach (var row in this.rows)
        {
            row.PropertyChanged += (_, e) =>
            {
                if (string.Equals(e.PropertyName, nameof(PreviewRow.Selected), StringComparison.Ordinal))
                {
                    if (!this.updatingPreset)
                    {
                        this.SetCustom();
                    }

                    this.UpdateStatus();
                }
            };
        }
    }

    private void IndigoNavigationChanged(object sender, SelectionChangedEventArgs e)
    {
        if (sender is ListBox && e.AddedItems.Count > 0)
        {
            this.UpdateIndigoPage();
        }
    }

    private void UpdateIndigoPage()
    {
        if (this.LegacyPolicySurface is null || this.IndigoDashboardSurface is null ||

            this.IndigoSecurityInspectionSurface is null || this.IndigoSupportSurface is null || this.IndigoProfilesSettingsSurface is null || this.IndigoFavoritesExchangeSurface is null || this.IndigoFeaturePendingSurface is null ||

            this.IndigoNavigation.SelectedItem is not ListBoxItem { Content: string name })
        {
            return;
        }

        this.UpdateIndigoFavoritesAndSettings(name);
        this.UpdateIndigoSupportAndSecurity(name);
    }

    private void ValidateReadOnlyGuideIndex(Action<bool, string> require)
    {
        var guide = new GuideWindow(this.help, this.records);

        require(guide.VisibleCount == this.help.Count, "guide index population");

        require(guide.ChapterCount == 13, "guide chapter population");

        guide.SelectChapter(2);

        require(guide.VisibleText.StartsWith("3. Quick start", StringComparison.Ordinal), "guide chapter navigation");

        guide.SearchFor("A001");

        require(guide.VisibleCount == 1, "guide ID search");

        foreach (var row in this.records)
        {
            guide.SearchFor(row.Id);

            guide.SelectExactResult(row.Id);

            require(
                string.Equals(guide.VisibleText, row.Id + " — " + row.Label + Environment.NewLine + Environment.NewLine + this.help.Find(row.Id)!.Article, StringComparison.Ordinal),
                "exact guide search result");
        }

        guide.Close();
    }

    private void UpdateIndigoSurfaceVisibility(string name)
    {
        bool isPolicyPage = string.Equals(name, "Policy Management", StringComparison.Ordinal);

        bool isDashboard = string.Equals(name, "Dashboard", StringComparison.Ordinal);

        bool isSecurityPage = name is "Baselines" or "Application Control" or "Compliance & Reports" or "Firewall" or "BitLocker" or "ASR" or "Exploit Protection" or "Event Logs" or "Hardware Security" or "System Analysis" or "Certificate Management" or "Service Security";

        bool isSupportPage = name is "Recovery" or "Help/Documentation";

        bool isOverviewPage = name is "Hardening Profiles" or "Settings";

        bool isLocalPreview = name is "Templates & Favorites" or "Import/Export";

        this.LegacyPolicySurface.Visibility = isPolicyPage ? Visibility.Visible : Visibility.Collapsed;

        this.IndigoDashboardSurface.Visibility = isDashboard ? Visibility.Visible : Visibility.Collapsed;

        this.IndigoSecurityInspectionSurface.Visibility = isSecurityPage ? Visibility.Visible : Visibility.Collapsed;

        this.IndigoSupportSurface.Visibility = isSupportPage ? Visibility.Visible : Visibility.Collapsed;

        this.IndigoProfilesSettingsSurface.Visibility = isOverviewPage ? Visibility.Visible : Visibility.Collapsed;

        this.IndigoFavoritesExchangeSurface.Visibility = isLocalPreview ? Visibility.Visible : Visibility.Collapsed;

        this.IndigoFeaturePendingSurface.Visibility = !isPolicyPage && !isDashboard && !isSecurityPage && !isSupportPage && !isOverviewPage && !isLocalPreview ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateIndigoFavoritesAndSettings(string name)
    {
        bool isFavoritesPage = string.Equals(name, "Templates & Favorites", StringComparison.Ordinal);

        bool isExchangePage = string.Equals(name, "Import/Export", StringComparison.Ordinal);

        bool isProfilesPage = string.Equals(name, "Hardening Profiles", StringComparison.Ordinal);

        bool isSettingsPage = string.Equals(name, "Settings", StringComparison.Ordinal);

        this.FavoritesTierButton.IsEnabled = isFavoritesPage;

        this.FavoritesToggleButton.IsEnabled = isFavoritesPage;

        this.FavoritesPolicyButton.IsEnabled = isFavoritesPage;

        this.ExchangeExportButton.IsEnabled = isExchangePage;

        this.ExchangeExcelExportButton.IsEnabled = isExchangePage;

        this.ExchangeInspectButton.IsEnabled = isExchangePage;

        this.FavoritesExchangePageName.Text = name;

        this.FavoritesExchangePageDescription.Text = isFavoritesPage

            ? "Highlight a catalog rule in Policy Management, then pin its identity for this session only. No selections or templates are persisted."

            : "Export canonical read-only catalog evidence or inspect a bounded copied JSON preview. Nothing here imports or applies a policy.";

        this.ProfilesSummaryButton.IsEnabled = isProfilesPage;

        this.ProfilesPolicyPageButton.IsEnabled = isProfilesPage;

        this.SettingsStatusButton.IsEnabled = isSettingsPage;

        this.ProfilesSettingsPageName.Text = name;

        this.ProfilesSettingsPageDescription.Text = isProfilesPage

            ? "Review exact original-catalog admission counts and historical profile membership; current effective security remains unknown."

            : "Inspect read-only native application status and in-memory preview selection. No saved preferences, policy actions or release permissions are changed.";
    }

    private void UpdateIndigoSupportAndSecurity(string name)
    {
        bool isRecoveryPage = string.Equals(name, "Recovery", StringComparison.Ordinal);

        bool isGuidePage = string.Equals(name, "Help/Documentation", StringComparison.Ordinal);

        this.UpdateIndigoSurfaceVisibility(name);
        this.SupportGuideButton.IsEnabled = isGuidePage;

        this.SupportLegacyInspectionButton.IsEnabled = isRecoveryPage;

        this.SupportPageName.Text = name;

        this.SupportPageDescription.Text = isGuidePage

            ? "The existing offline guide can be read, but individual policy help semantics have not been independently approved."

            : "Inspect a user-selected copied legacy XML file for bounded metadata only; this is not a native recovery validation or restore permit.";

        this.SecurityInspectionPageName.Text = name;

        this.WdacXmlPreviewButton.IsEnabled = string.Equals(name, "Application Control", StringComparison.Ordinal);

        this.DisaStigXccdfPreviewButton.IsEnabled = string.Equals(name, "Baselines", StringComparison.Ordinal);

        this.AppLockerXmlPreviewButton.IsEnabled = string.Equals(name, "Application Control", StringComparison.Ordinal);
        this.CodeIntegrityCopiedEventButton.IsEnabled = string.Equals(name, "Application Control", StringComparison.Ordinal);
        this.CodeIntegrityCopiedEventCompareButton.IsEnabled = string.Equals(name, "Application Control", StringComparison.Ordinal);
        this.CodeIntegrityCopiedEventCompareButton.Visibility = string.Equals(name, "Application Control", StringComparison.Ordinal) ? Visibility.Visible : Visibility.Collapsed;
        this.MicrosoftAuditSourceCompareButton.IsEnabled = string.Equals(name, "Baselines", StringComparison.Ordinal);
        this.MicrosoftRegistrySourceInspectButton.IsEnabled = string.Equals(name, "Baselines", StringComparison.Ordinal);
        this.MicrosoftSecurityInfInspectButton.IsEnabled = string.Equals(name, "Baselines", StringComparison.Ordinal);

        this.IndigoPendingPageName.Text = name;
    }

    /// <summary>Checks offline guide indexing and navigation against every admitted catalog rule.</summary>
    /// <param name="require">The validation callback.</param>
    private void CheckPreviewGuideAndNavigation(Action<bool, string> require)
    {
        this.RowsGrid.SelectedItem = null;

        require(!this.MoreInfoLink.IsEnabled && this.CreateSelectedHelp(setOwner: false) is null, "no selection after filtering");

        require(this.rows.TrueForAll(r => !r.Selected), "help preserves pending selection");

        this.ValidateReadOnlyGuideIndex(require);

        this.RowsGrid.SelectedItem = null;

        require(this.NavigationTree.Items is [TreeViewItem { Items.Count: 14 }], "reference navigation regions and REV005 cross-index");

        var root = this.NavigationTree.Items[0] as TreeViewItem ?? throw new InvalidOperationException("Missing root navigation item.");

        var first = root.Items[0] as TreeViewItem ?? throw new InvalidOperationException("Missing first navigation item.");

        first.IsSelected = true;

        require(this.view.Cast<PreviewRow>().All(r => string.Equals(CatalogNavigation.Group(r.Entry), "Microsoft Defender", StringComparison.Ordinal)) && this.view.Cast<PreviewRow>().Any(), "navigation filters actual catalog");

        var excluded = root.Items[13] as TreeViewItem ?? throw new InvalidOperationException("Missing nonqualified navigation item.");

        require(excluded.Header is string label && label.StartsWith($"Nonqualified and Incompatible Policies ({this.rows.Count(row => !row.CanSelect)})", StringComparison.Ordinal), "explicit REV005 cross-index label");

        excluded.IsSelected = true;

        require(this.view.Cast<PreviewRow>().Count() == this.rows.Count(row => !row.CanSelect) && this.view.Cast<PreviewRow>().All(row => !row.CanSelect && !row.Selected && this.rows.Contains(row)), "REV005 cross-index reuses all original immutable identities");

        root.IsSelected = true;

        require(this.RowsGrid.Items.Count == this.records.Count, "all settings restored");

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

            var expectedCount = RuleQualificationRegistry.ForPreset(this.records, preset, this.build).Count;

            require(expectedCount == 0 && this.rows.TrueForAll(r => !r.Selected), "unqualified historical presets never select rows");

            require(this.rows.TrueForAll(r => !r.CanSelect), "REV005 approval evidence pending for all controls");
        }

        this.ClearSelection();

        require(this.rows.TrueForAll(r => !r.Selected), "clear selection");

        this.FilterBox.Text = "R001";

        require(this.view.Cast<PreviewRow>().Any(r => string.Equals(r.Entry.Id, "R001", StringComparison.Ordinal)), "filter contains expected row");

        this.SelectVisibleClick(this, e);

        require(this.rows.TrueForAll(r => !r.Selected), "select visible excludes every unqualified control");

        this.ClearVisibleClick(this, e);

        require(this.rows.TrueForAll(r => !r.Selected), "visible clearing");

        this.FilterBox.Text = string.Empty;

        require(this.RowsGrid.Items.Count == this.records.Count, "filter reset");

        var custom = this.rows.First(r => r.Entry.CustomOnly && r.Applicable);

        custom.Selected = true;

        require(custom is { Selected: false, CanSelect: false }, "unapproved custom-only selection is denied");

        this.RowsGrid.SelectedItem = custom;

        var customHelp = this.CreateSelectedHelp(setOwner: false);

        require(customHelp is not null && string.Equals(customHelp.ArticleText, this.help.Find(custom.Entry.Id)!.Article, StringComparison.Ordinal), "custom-only popup");

        customHelp!.Close();

        require(!custom.Selected && this.RowsGrid.SelectedItem == custom, "popup inspection does not authorize a custom-only control");

        this.RemoveSelectedClick(this, e);

        require(!custom.Selected, "selected-row removal");

        require(this.rows.TrueForAll(r => !r.Selected), "final selection cleared");

        require(!this.ApplyBlockedButton.IsEnabled && !this.ResetBlockedButton.IsEnabled, "mutation stays disabled");

        this.CheckPreviewConflictSafety(require);
    }

    private void CheckPreviewConflictSafety(Action<bool, string> require)
    {
        var conflicts = SelectionPreview.Build(
            this.records,
            new HashSet<string>(StringComparer.Ordinal) { "R219", "R105" },
            this.build,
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
        require(this.RowsGrid.Items.Count == this.records.Count && this.rows.Count == this.records.Count, "catalog grid population");

        require(
            this.RowsGrid.Columns.OfType<DataGridBoundColumn>().Any(column =>

                column.Binding is Binding binding &&

                string.Equals(binding.Path?.Path, nameof(PreviewRow.QualificationStatus), StringComparison.Ordinal)),
            "qualification status remains bound to the exact typed row property");

        require(
            this.rows.All(row => string.Equals(
                row.QualificationStatus,
                RuleQualificationRegistry.Inspect(row.Entry).Status,
                StringComparison.Ordinal)),
            "each displayed qualification status matches the authoritative per-rule status");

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

    private RuleArticle? SelectedArticle() => this.help.Find((this.RowsGrid.SelectedItem as PreviewRow)?.Entry.Id);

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

    private void InspectProfilesClick(object sender, RoutedEventArgs e)
    {
        var report = ReadOnlyCatalogEvidence.ReadBaselines(this.records, this.build);

        MessageBox.Show(this, string.Join(Environment.NewLine, report), "Read-only profile admission");
    }

    private void InspectSettingsClick(object sender, RoutedEventArgs e)
    {
        if (this.IndigoNavigation.SelectedIndex == 19)
        {
            ApplicationPreferencePreview current = this.sessionSettings with
            {
                Theme = this.ThemeChoiceBox.SelectedIndex == 1 ? "Enterprise Light" : "Refined Indigo",
            };

            var window = new ApplicationSettingsDraftWindow(current, this.records) { Owner = this };

            if (window.ShowDialog() == true && window.SessionSelection is { } accepted)
            {
                ApplicationPreferencePreviewCodec.RequireValid(accepted);

                this.sessionSettings = accepted;

                this.ThemeChoiceBox.SelectedIndex = string.Equals(accepted.Theme, "Enterprise Light", StringComparison.Ordinal) ? 1 : 0;

                this.Status.Text = "Session preference accepted; no disk, scheduled task, or Windows policy action.";
            }

            return;
        }

        var report = ReadOnlyApplicationSettingsEvidence.Read(this.records, this.presetLabel);

        MessageBox.Show(this, string.Join(Environment.NewLine, report), "Read-only native application status");
    }

    private void OpenPolicyPageClick(object sender, RoutedEventArgs e)
    {
        this.IndigoNavigation.SelectedIndex = 3;
    }

    private void InspectTemplatesClick(object sender, RoutedEventArgs e)
    {
        var report = ReadOnlyCatalogEvidence.ReadBaselines(this.records, this.build);

        MessageBox.Show(this, string.Join(Environment.NewLine, report), "Read-only historical tier membership");
    }

    private void ToggleFavoriteClick(object sender, RoutedEventArgs e)
    {
        _ = RuleQualificationRegistry.Nonqualified(this.records);

        if (this.RowsGrid.SelectedItem is not PreviewRow row ||

            !this.records.Any(entry => ReferenceEquals(entry, row.Entry)))
        {
            this.FavoritesSessionStatus.Text = "Select a source rule in Policy Management before pinning it. No Windows changes.";

            return;
        }

        if (!this.sessionFavorites.Add(row.Entry.Id))
        {
            this.sessionFavorites.Remove(row.Entry.Id);
        }

        this.FavoritesSessionStatus.Text = "Session favorites: " +

            this.sessionFavorites.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) +

            ". Reference IDs: " + string.Join(", ", this.sessionFavorites.OrderBy(id => id, StringComparer.Ordinal)) +

            ". Nothing is saved or applied.";
    }

    private void ExportCatalogEvidenceClick(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export nonauthorizing native catalog evidence (new file only)",
            Filter = "JSON files (*.json)|*.json",
            FileName = "SecurityCatalogEvidencePreview.json",
            AddExtension = true,
            OverwritePrompt = false,
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            byte[] evidence = ReadOnlyCatalogInterchange.Export(this.records);

            using var stream = new FileStream(dialog.FileName, FileMode.CreateNew, FileAccess.Write, FileShare.None);

            stream.Write(evidence);

            stream.Flush(flushToDisk: true);

            MessageBox.Show(this, "Read-only catalog evidence written to a new file. No policies were imported or changed.", "Offline evidence preview");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or System.Security.SecurityException)
        {
            MessageBox.Show(this, "Catalog evidence was not exported. No Windows policies were changed.", "Offline evidence preview");
        }
    }

    /// <summary>Exports only the approved original catalog identity as inert native XLSX.</summary>
    private void ExportCatalogWorkbookClick(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export original catalog reference (read-only, new Excel file)",
            Filter = "Excel workbook (*.xlsx)|*.xlsx",
            FileName = "SecurityCatalogOriginalReference.xlsx",
            AddExtension = true,
            OverwritePrompt = false,
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            byte[] workbook = CatalogWorkbookExport.Export(this.records);

            using var stream = new FileStream(dialog.FileName, FileMode.CreateNew, FileAccess.Write, FileShare.None);

            stream.Write(workbook);

            stream.Flush(flushToDisk: true);

            MessageBox.Show(this, "Original catalog exported as reference only. No Windows policies were imported, applied or reset.", "Excel reference");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or System.Security.SecurityException or System.Xml.XmlException)
        {
            MessageBox.Show(this, "Excel catalog export was rejected. No policies or recovery data changed.", "Excel reference");
        }
    }

    private void InspectCatalogEvidenceClick(object sender, RoutedEventArgs e) =>

        UiEventBoundary.Start(this.InspectCatalogEvidenceCoreAsync, () => this.Status.Text = "Offline evidence inspection failed unexpectedly. No changes made.");

    private async Task InspectCatalogEvidenceCoreAsync()
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Inspect copied native catalog evidence (read-only)",
            Filter = "JSON files (*.json)|*.json",
            CheckFileExists = true,
            Multiselect = false,
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            var report = await Task.Run(
                () =>
                {
                    var read = HandleFileInspection.ReadBounded(dialog.FileName, ReadOnlyCatalogInterchange.MaximumBytes, requireProtectedAcl: false);

                    return ReadOnlyCatalogInterchange.Inspect(read.Content, this.records);
                },
                CancellationToken.None).ConfigureAwait(true);

            string summary = string.Join(Environment.NewLine, report) + Environment.NewLine + "No policies were imported or changed.";

            MessageBox.Show(this, summary, "Validated nonauthorizing catalog evidence");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or System.Security.SecurityException or Win32Exception)
        {
            MessageBox.Show(this, "Copied catalog evidence was rejected or unavailable. No changes made.", "Offline evidence preview");
        }
    }

    private void HelpClick(object sender, RoutedEventArgs e)
    {
        var dialog = new GuideWindow(this.help, this.records) { Owner = this };

        dialog.ShowDialog();
    }

    private void UpdateStatus() => this.Status.Text = $"{this.presetLabel} | Selected: {this.rows.Count(r => r.Selected)} / {this.rows.Count} | REV008 pending: {this.rows.Count(r => !r.CanSelect)} | New: unknown | Default reset: blocked | Managed IDs: unknown";

    private void SetCustom()
    {
        this.presetLabel = "Custom";

        this.updatingPreset = true;

        try
        {
            this.PresetBox.SelectedIndex = 7;
        }
        finally
        {
            this.updatingPreset = false;
        }
    }

    private void SetPreset(Preset p)
    {
        this.updatingPreset = true;

        try
        {
            var ids = RuleQualificationRegistry.ForPreset(this.records, p, this.build);

            foreach (var row in this.rows)
            {
                row.Selected = ids.Contains(row.Entry.Id);
            }

            this.PresetBox.SelectedIndex = p switch
            {
                Preset.Maximal => 4,
                Preset.Medium => 5,
                Preset.Minimum => 6,
                _ => throw new InvalidOperationException("Unrecognized cumulative hardening preset."),
            };

            this.presetLabel = p == Preset.Maximal ? "Maximum" : p.ToString();
        }
        finally
        {
            this.updatingPreset = false;
        }

        this.UpdateStatus();
    }

    private TreeViewItem Node(string label, IEnumerable<CatalogEntry> entries, bool document = false)
    {
        var ids = entries.Select(r => r.Id).ToHashSet(StringComparer.Ordinal);

        // The real XAML item-container style owns both static header templates.
        // Apply it to manually constructed navigation nodes before UI display.
        var style = this.NavigationTree.ItemContainerStyle ?? throw new InvalidOperationException("Missing navigation style.");

        return new TreeViewItem
        {
            Header = $"{label} ({ids.Count})",
            Tag = ids,
            Uid = document ? "Document" : "Folder",
            Style = style,
        };
    }

    private void BuildNavigation()
    {
        var root = this.Node("All settings", this.records);

        root.IsExpanded = true;

        this.NavigationTree.Items.Add(root);

        string[] groups = ["Microsoft Defender", "Identity & Credentials", "Exploit Protection", "BitLocker", "Network Security", "Auditing", "Windows Settings", "Application Control", "Printing", "Services", "User Rights", "System Hardening", "CIS Additions"];

        foreach (var group in groups)
        {
            var members = this.records.Where(r => string.Equals(CatalogNavigation.Group(r), group, StringComparison.Ordinal) || (string.Equals(group, "CIS Additions", StringComparison.Ordinal) && r.Page.Contains("CIS", StringComparison.OrdinalIgnoreCase))).ToArray();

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

        root.Items.Add(this.Node("Nonqualified and Incompatible Policies", RuleQualificationRegistry.Nonqualified(this.records)));

        root.IsSelected = true;
    }

    private void ApplyNavigation()
    {
        this.navigationIds = (this.NavigationTree.SelectedItem as TreeViewItem)?.Tag as IReadOnlySet<string>;

        this.FilterRows();
    }

    private void CloseClick(object sender, RoutedEventArgs e) => this.Close();

    private void ReportsClick(object sender, RoutedEventArgs e) => this.PreviewClick(sender, e);

    private void SelectVisibleClick(object sender, RoutedEventArgs e)
    {
        foreach (PreviewRow row in this.view)
        {
            if (row.CanSelect && !row.Entry.CustomOnly)
            {
                row.Selected = true;
            }
        }
    }

    private void ClearVisibleClick(object sender, RoutedEventArgs e)
    {
        foreach (PreviewRow row in this.view)
        {
            row.Selected = false;
        }
    }

    private void ClearSelection()
    {
        foreach (var row in this.rows)
        {
            row.Selected = false;
        }
    }

    private void PreviewClick(object sender, RoutedEventArgs e)
    {
        var ids = this.rows.Where(r => r.Selected).Select(r => r.Entry.Id).ToHashSet(StringComparer.Ordinal);

        var preview = SelectionPreview.Build(this.records, ids, this.build, this.rows.ToDictionary(r => r.Entry.Id, r => r.Observation, StringComparer.Ordinal));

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

    private void InspectLegacyClick(object sender, RoutedEventArgs e) =>

        UiEventBoundary.Start(this.InspectLegacyClickCoreAsync, () => this.Status.Text = "Legacy inspection failed unexpectedly. No changes made.");

    private async Task InspectLegacyClickCoreAsync()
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

                    return LegacyStateInspection.Inspect(stream, this.records);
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

    private void LoadCopiedSelectionClick(object sender, RoutedEventArgs e) =>

        UiEventBoundary.Start(this.LoadCopiedSelectionClickCoreAsync, () => this.Status.Text = "Selection inspection failed unexpectedly. No changes made.");

    private async Task LoadCopiedSelectionClickCoreAsync()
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

                    return LegacyStateInspection.Inspect(stream, this.records);
                },
                CancellationToken.None).ConfigureAwait(true);

            if (header.Pending)
            {
                MessageBox.Show(this, "Pending recovery state: selection import blocked.");

                return;
            }

            var selected = header.DesiredIds.ToHashSet(StringComparer.Ordinal);

            if (this.rows.Exists(r => selected.Contains(r.Entry.Id) && !r.CanSelect))
            {
                MessageBox.Show(this, "REV005 independent policy qualification is pending. Saved selection rejected; no changes made.");

                return;
            }

            if (MessageBox.Show(this, $"Replace the preview selection with {selected.Count} copied IDs? No policy or recovery state will be changed.", "Load selection", MessageBoxButton.YesNo) != MessageBoxResult.Yes)
            {
                return;
            }

            foreach (var row in this.rows)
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

    /// <summary>Launches read-only native feature inspection through the observed UI task boundary.</summary>
    /// <summary>Opens a user-selected copied WDAC XML source; never imports or deploys it.</summary>
    /// <summary>Opens a copied AppLocker XML policy for read-only, non-authorizing inspection.</summary>
    private void InspectAppLockerXmlClick(object sender, RoutedEventArgs e) =>

        UiEventBoundary.Start(
            this.InspectAppLockerXmlCoreAsync,
            () => this.SecurityInspectionStatus.Text = "AppLocker XML inspection failed. No policy changes were made.");

    private async Task InspectAppLockerXmlCoreAsync()
    {
        if (this.IndigoNavigation.SelectedIndex != 4)
        {
            return;
        }

        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Inspect a copied AppLocker XML policy (read-only)",
            Filter = "AppLocker XML files (*.xml)|*.xml",
            CheckFileExists = true,
            Multiselect = false,
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        this.AppLockerXmlPreviewButton.IsEnabled = false;

        try
        {
            AppLockerXmlPreview candidate = await Task.Run(
                () =>
                {
                    var snapshot = HandleFileInspection.ReadBounded(
                        dialog.FileName, 1_000_000, requireProtectedAcl: false);

                    return ReadOnlyAppLockerXmlPreview.Parse(snapshot.Content);
                },
                CancellationToken.None).ConfigureAwait(true);

            if (this.IndigoNavigation.SelectedIndex != 4)
            {
                return;
            }

            this.SecurityInspectionStatus.Text =

                "Copied AppLocker source rules inspected read-only; actual enforcement and trust remain unknown.";

            var sourceWindow = new AppLockerSourceWindow(candidate) { Owner = this };

            sourceWindow.ShowDialog();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or System.Security.SecurityException or Win32Exception)
        {
            this.SecurityInspectionStatus.Text = "Copied AppLocker XML was rejected or inaccessible. No policy changes were made.";

            MessageBox.Show(this, "The copied AppLocker XML could not be inspected safely. No changes were made.", "Read-only AppLocker source inspection");
        }
        finally
        {
            this.AppLockerXmlPreviewButton.IsEnabled = this.IndigoNavigation.SelectedIndex == 4;
        }
    }

    /// <summary>Compares two copied Microsoft audit-baseline CSVs, never imports or applies them.</summary>
    private void CompareMicrosoftAuditSourcesClick(object sender, RoutedEventArgs e) =>

        UiEventBoundary.Start(
            this.CompareMicrosoftAuditSourcesCoreAsync,
            () => this.SecurityInspectionStatus.Text =

                "Microsoft audit source comparison failed unexpectedly. No changes made.");

    private async Task CompareMicrosoftAuditSourcesCoreAsync()
    {
        if (this.IndigoNavigation.SelectedIndex != 1)
        {
            return;
        }

        var selectedSources = this.ChooseCopiedMicrosoftAuditSources();
        if (selectedSources is not { } files)
        {
            return;
        }

        this.MicrosoftAuditSourceCompareButton.IsEnabled = false;

        try
        {
            MicrosoftGpoAuditDeltaPreview delta = await Task.Run(
                () => CompareCopiedMicrosoftAuditBytes(files.PriorFile, files.NextFile),
                CancellationToken.None).ConfigureAwait(true);

            if (this.IndigoNavigation.SelectedIndex != 1)
            {
                return;
            }

            this.SecurityInspectionStatus.Text =

                "Two copied Microsoft audit sources compared. No approved baseline or host compliance inferred.";

            var viewer = new MicrosoftAuditSourceDeltaWindow(delta) { Owner = this };

            viewer.ShowDialog();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or

            System.Text.DecoderFallbackException or UnauthorizedAccessException or

            ArgumentException or InvalidOperationException or

            System.Security.SecurityException or Win32Exception)
        {
            this.SecurityInspectionStatus.Text =

                "Copied Microsoft audit CSV sources were invalid or inaccessible; no settings changed.";

            MessageBox.Show(
                this,
                "The copied audit sources cannot be compared safely. No policy was imported or changed.",
                "Read-only Microsoft audit source comparison");
        }
        finally
        {
            this.MicrosoftAuditSourceCompareButton.IsEnabled = this.IndigoNavigation.SelectedIndex == 1;
        }
    }

    /// <summary>Inspects a copied Microsoft GPO Registry.pol with explicit user-confirmed scope.</summary>
    private void InspectMicrosoftRegistrySourceClick(object sender, RoutedEventArgs e) =>
        UiEventBoundary.Start(
            this.InspectMicrosoftRegistrySourceCoreAsync,
            () => this.SecurityInspectionStatus.Text =
                "Copied Microsoft Registry.pol inspection failed. No security changes made.");

    private async Task InspectMicrosoftRegistrySourceCoreAsync()
    {
        if (this.IndigoNavigation.SelectedIndex != 1)
        {
            return;
        }

        string? copiedRegistrySource = this.ChooseCopiedMicrosoftRegistrySource(out string scope);
        if (copiedRegistrySource is null)
        {
            return;
        }

        this.MicrosoftRegistrySourceInspectButton.IsEnabled = false;
        try
        {
            MicrosoftGpoRegistryPreview report = await Task.Run(
                () =>
                {
                    var snapshot = HandleFileInspection.ReadBounded(
                        copiedRegistrySource, 16 * 1024 * 1024, requireProtectedAcl: false);
                    return ReadOnlyMicrosoftGpoRegistryPreview.Parse(snapshot.Content, scope);
                },
                CancellationToken.None).ConfigureAwait(true);
            if (this.IndigoNavigation.SelectedIndex != 1)
            {
                return;
            }

            this.SecurityInspectionStatus.Text =
                "Copied Microsoft Registry.pol parsed read-only; scope user-declared, no approved rule mappings.";
            var window = MicrosoftGpoSourceInventoryWindow.FromRegistry(report);
            window.Owner = this;
            window.ShowDialog();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or
            UnauthorizedAccessException or ArgumentException or InvalidOperationException or
            System.Text.DecoderFallbackException or System.Security.SecurityException or Win32Exception)
        {
            this.SecurityInspectionStatus.Text =
                "Copied Microsoft Registry.pol was rejected or inaccessible. No settings changed.";
            MessageBox.Show(
                this,
                "The copied Registry.pol source could not be inspected safely. Nothing was applied or reset.",
                "Read-only GPO registry inspection");
        }
        finally
        {
            this.MicrosoftRegistrySourceInspectButton.IsEnabled = this.IndigoNavigation.SelectedIndex == 1;
        }
    }

    /// <summary>Inspects a bounded copied GptTmpl.inf source, never live security policy.</summary>
    private void InspectMicrosoftSecurityInfClick(object sender, RoutedEventArgs e) =>
        UiEventBoundary.Start(
            this.InspectMicrosoftSecurityInfCoreAsync,
            () => this.SecurityInspectionStatus.Text =
                "Copied Microsoft GptTmpl.inf inspection failed. No security changes made.");

    private async Task InspectMicrosoftSecurityInfCoreAsync()
    {
        if (this.IndigoNavigation.SelectedIndex != 1)
        {
            return;
        }

        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select copied Microsoft GPO GptTmpl.inf (read-only)",
            Filter = "Security INF files (*.inf)|*.inf",
            CheckFileExists = true,
            Multiselect = false,
        };
        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        this.MicrosoftSecurityInfInspectButton.IsEnabled = false;
        try
        {
            MicrosoftGpoSecurityInfPreview report = await Task.Run(
                () =>
                {
                    var snapshot = HandleFileInspection.ReadBounded(
                        dialog.FileName, 2_000_000, requireProtectedAcl: false);
                    return ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(snapshot.Content);
                },
                CancellationToken.None).ConfigureAwait(true);
            if (this.IndigoNavigation.SelectedIndex != 1)
            {
                return;
            }

            this.SecurityInspectionStatus.Text =
                "Copied Microsoft GptTmpl.inf inspected; service tuples and catalog mappings remain unapproved.";
            var window = MicrosoftGpoSourceInventoryWindow.FromSecurityInf(report);
            window.Owner = this;
            window.ShowDialog();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or
            UnauthorizedAccessException or ArgumentException or InvalidOperationException or
            System.Text.DecoderFallbackException or System.Security.SecurityException or Win32Exception)
        {
            this.SecurityInspectionStatus.Text =
                "Copied Microsoft GptTmpl.inf was rejected or inaccessible. No settings changed.";
            MessageBox.Show(
                this,
                "The copied security INF source could not be inspected safely. Nothing was applied or reset.",
                "Read-only GPO security INF inspection");
        }
        finally
        {
            this.MicrosoftSecurityInfInspectButton.IsEnabled = this.IndigoNavigation.SelectedIndex == 1;
        }
    }

    /// <summary>Inspects a user-selected DISA Windows 11 XCCDF source without applying any policy.</summary>
    private void InspectDisaStigXccdfClick(object sender, RoutedEventArgs e) =>

        UiEventBoundary.Start(
            this.InspectDisaStigXccdfCoreAsync,
            () => this.SecurityInspectionStatus.Text = "DISA STIG source inspection failed. No policy changes were made.");

    private async Task InspectDisaStigXccdfCoreAsync()
    {
        if (this.IndigoNavigation.SelectedIndex != 1)
        {
            return;
        }

        string? sourceFileName = this.ChooseCopiedDisaStigXccdfSource();
        if (sourceFileName is null)
        {
            return;
        }

        this.DisaStigXccdfPreviewButton.IsEnabled = false;

        try
        {
            DisaStigXccdfSnapshot candidate = await Task.Run(
                () =>
                {
                    var snapshot = HandleFileInspection.ReadBounded(
                        sourceFileName, 4_000_000, requireProtectedAcl: false);

                    return ReadOnlyDisaStigXccdfPreview.Parse(snapshot.Content);
                },
                CancellationToken.None).ConfigureAwait(true);

            if (this.IndigoNavigation.SelectedIndex != 1)
            {
                return;
            }

            this.SecurityInspectionStatus.Text =

                "Copied DISA XCCDF source parsed read-only; no mapping or compliance claims admitted.";

            var sourceWindow = new DisaStigSourceWindow(candidate) { Owner = this };

            sourceWindow.ShowDialog();
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or System.Security.SecurityException or Win32Exception)
        {
            this.SecurityInspectionStatus.Text =

                "Copied DISA XCCDF was rejected or inaccessible. No policy changes were made.";

            MessageBox.Show(
                this,
                "The copied DISA STIG XCCDF XML could not be inspected safely. No changes were made.",
                "Read-only DISA XCCDF source inspection");
        }
        finally
        {
            this.DisaStigXccdfPreviewButton.IsEnabled = this.IndigoNavigation.SelectedIndex == 1;
        }
    }

    private void InspectWdacXmlClick(object sender, RoutedEventArgs e) =>

        UiEventBoundary.Start(
            this.InspectWdacXmlCoreAsync,
            () => this.SecurityInspectionStatus.Text = "WDAC XML inspection failed. No policy changes were made.");

    private async Task InspectWdacXmlCoreAsync()
    {
        if (this.IndigoNavigation.SelectedIndex != 4)
        {
            return;
        }

        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Inspect a copied WDAC SiPolicy XML source (read-only)",
            Filter = "WDAC XML files (*.xml)|*.xml",
            CheckFileExists = true,
            Multiselect = false,
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        this.WdacXmlPreviewButton.IsEnabled = false;

        try
        {
            var assessment = await Task.Run(
                () => InspectCopiedWdacSourceBytes(dialog.FileName),
                CancellationToken.None).ConfigureAwait(true);

            if (this.IndigoNavigation.SelectedIndex != 4)
            {
                return;
            }

            this.SecurityInspectionStatus.Text =

                "Copied WDAC file-rule source inspected read-only. Authenticity and enforcement remain unknown.";

            var sourceWindow = new WdacFileRuleSourceWindow(assessment.Candidate, assessment.Schema)
            {
                Owner = this,
            };

            sourceWindow.ShowDialog();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or System.Security.SecurityException or Win32Exception)
        {
            this.SecurityInspectionStatus.Text = "Copied WDAC XML was rejected or inaccessible. No policy changes were made.";

            MessageBox.Show(this, "The copied WDAC XML could not be inspected safely. No changes were made.", "Read-only WDAC source inspection");
        }
        finally
        {
            this.WdacXmlPreviewButton.IsEnabled = this.IndigoNavigation.SelectedIndex == 4;
        }
    }

    private void InspectSecurityFeatureClick(object sender, RoutedEventArgs e) =>

        UiEventBoundary.Start(
            () => this.InspectSecurityFeatureCoreAsync(sender),
            () => this.SecurityInspectionStatus.Text = "Security inspection failed unexpectedly. No changes made.");

    private async Task InspectSecurityFeatureCoreAsync(object sender)
    {
        if (sender is not Button button)
        {
            return;
        }

        int index = this.IndigoNavigation.SelectedIndex;

        if (index is not (1 or 4 or 5 or 6 or 7 or 8 or 9 or 10 or 11 or 12 or 13 or 14))
        {
            return;
        }

        button.IsEnabled = false;

        this.SecurityInspectionStatus.Text = "Inspecting native read-only indicators. No changes made.";

        try
        {
            var report = await Task.Run(
                () => index switch
                {
                    1 => ReadOnlyCatalogEvidence.ReadBaselines(this.records, this.build),
                    4 => ReadOnlyApplicationControlReport.Read(),
                    5 => ReadOnlyCatalogEvidence.ReadCompliance(this.records),
                    6 => ReadOnlyNetworkStorageObservations.ReadFirewall().Concat(ReadOnlyFirewallRulePopulation.Read()).ToArray(),
                    7 => ReadOnlyNetworkStorageObservations.ReadBitLocker(),
                    8 => ReadOnlyDefenderAsrObservations.Read(),
                    9 => ReadOnlyExploitCertificateObservations.ReadExploitProtection(),
                    10 => ReadOnlyEventServiceObservations.ReadEventLogs(),
                    11 => ReadinessProbes.ReadHardwareSecurity(),
                    12 => ReadinessProbes.ReadSystemAnalysis(),
                    13 => ReadOnlyExploitCertificateObservations.ReadCertificateManagement(),
                    14 => ReadOnlyEventServiceObservations.ReadServiceSecurity(),
                    _ => [],
                },
                CancellationToken.None).ConfigureAwait(true);

            if (this.IndigoNavigation.SelectedIndex == index)
            {
                this.SecurityInspectionStatus.Text = "Inspection complete. Enforcement and compliance remain unqualified.";

                MessageBox.Show(this, string.Join(Environment.NewLine, report), "Read-only native security indicators");
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or System.Xml.XmlException or System.Security.SecurityException or Win32Exception or System.Management.ManagementException or System.Runtime.InteropServices.COMException)
        {
            this.SecurityInspectionStatus.Text = "Native observation unavailable. No changes made.";
        }
        finally
        {
            button.IsEnabled = true;
        }
    }

    private void ReadinessClick(object sender, RoutedEventArgs e) =>

        UiEventBoundary.Start(() => this.ReadinessClickCoreAsync(sender), () => this.Status.Text = "Readiness failed unexpectedly. No changes made.");

    private async Task ReadinessClickCoreAsync(object sender)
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

        this.view.Filter = o => o is PreviewRow r && (this.navigationIds is null || this.navigationIds.Contains(r.Entry.Id)) &&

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

                var audit = AuditReportReader.Read(this.records);

                cancellationToken.ThrowIfCancellationRequested();

                var exportedSecurity = SecurityExportReader.Read(this.records);

                cancellationToken.ThrowIfCancellationRequested();

                return await ReadOnlyScanCoordinator.ScanAsync(
                    this.records,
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

    private void RefreshClick(object sender, RoutedEventArgs e) =>

        UiEventBoundary.Start(this.RefreshClickCoreAsync, () => this.Status.Text = "Read-only refresh failed unexpectedly. Previous observations retained.");

    private async Task RefreshClickCoreAsync()
    {
        if (this.activeRefresh is { } runningRefresh)
        {
            this.RefreshButton.IsEnabled = false;

            try
            {
                await runningRefresh.CancelAsync().ConfigureAwait(true);
            }
            catch (ObjectDisposedException)
            {
                // The previous refresh already completed and disposed its cancellation source.
                this.RefreshButton.IsEnabled = true;
            }

            return;
        }

        using var cancellation = new CancellationTokenSource();

        this.activeRefresh = cancellation;

        this.RefreshButton.Content = "Cancel refresh";

        try
        {
            // All scan data is published to rows only after the complete task succeeds.
            var scan = await this.CollectReadOnlyObservationsAsync(cancellation.Token).ConfigureAwait(true);

            cancellation.Token.ThrowIfCancellationRequested();

            for (int i = 0; i < this.rows.Count; i++)
            {
                this.rows[i].SetLive(scan.Items[i].Live);

                this.rows[i].SetPolicy(scan.Items[i].Policy);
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
            this.activeRefresh = null;

            this.RefreshButton.Content = "Refresh current";

            this.RefreshButton.IsEnabled = true;
        }
    }

    private string? ChooseCopiedMicrosoftRegistrySource(out string scope)
    {
        scope = string.Empty;
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select copied Microsoft GPO Registry.pol (read-only)",
            Filter = "Registry policy files (*.pol)|*.pol",
            CheckFileExists = true,
            Multiselect = false,
        };
        if (dialog.ShowDialog(this) != true)
        {
            return null;
        }

        MessageBoxResult selected = MessageBox.Show(
            this,
            "Select the scope of the copied GPO source. Yes = Computer; No = User; Cancel = stop. The source file does not authenticate its origin or scope.",
            "Confirm copied Registry.pol scope (source only)",
            MessageBoxButton.YesNoCancel,
            MessageBoxImage.Question);
        if (selected is not (MessageBoxResult.Yes or MessageBoxResult.No))
        {
            return null;
        }

        scope = selected == MessageBoxResult.Yes ? "Computer" : "User";
        return dialog.FileName;
    }

    private string? ChooseCopiedDisaStigXccdfSource()
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Inspect copied DISA Windows 11 STIG XCCDF XML (read-only)",
            Filter = "DISA XCCDF XML files (*.xml)|*.xml",
            CheckFileExists = true,
            Multiselect = false,
        };

        if (dialog.ShowDialog(this) != true)
        {
            return null;
        }

        return dialog.FileName;
    }

    private (string PriorFile, string NextFile)? ChooseCopiedMicrosoftAuditSources()
    {
        var first = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select first copied Microsoft baseline audit.csv (read-only)",
            Filter = "CSV files (*.csv)|*.csv",
            CheckFileExists = true,
            Multiselect = false,
        };

        if (first.ShowDialog(this) != true)
        {
            return null;
        }

        var second = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select next copied Microsoft baseline audit.csv (read-only)",
            Filter = "CSV files (*.csv)|*.csv",
            CheckFileExists = true,
            Multiselect = false,
        };

        if (second.ShowDialog(this) != true)
        {
            return null;
        }

        return (first.FileName, second.FileName);
    }

    private void VerifyIndigoPageVisualAndControlContracts(int i)
    {
        bool policy = i == 3;

        bool dashboard = i == 0;

        bool securityDetail = i is 1 or 4 or 5 or 6 or 7 or 8 or 9 or 10 or 11 or 12 or 13 or 14;

        bool supportDetail = i is 15 or 18;

        bool overviewDetail = i is 2 or 19;

        bool localPreview = i is 16 or 17;

        if ((this.LegacyPolicySurface.Visibility == Visibility.Visible) != policy ||

            (this.IndigoFeaturePendingSurface.Visibility == Visibility.Visible) != (!policy && !dashboard && !securityDetail && !supportDetail && !overviewDetail && !localPreview) ||

            (this.IndigoDashboardSurface.Visibility == Visibility.Visible) != dashboard ||

            (this.IndigoSecurityInspectionSurface.Visibility == Visibility.Visible) != securityDetail ||

            (this.IndigoSupportSurface.Visibility == Visibility.Visible) != supportDetail ||

            (this.IndigoProfilesSettingsSurface.Visibility == Visibility.Visible) != overviewDetail ||

            (this.IndigoFavoritesExchangeSurface.Visibility == Visibility.Visible) != localPreview ||

            this.FavoritesTierButton.IsEnabled != (i == 16) ||

            this.FavoritesToggleButton.IsEnabled != (i == 16) ||

            this.FavoritesPolicyButton.IsEnabled != (i == 16) ||

            this.ExchangeExportButton.IsEnabled != (i == 17) ||

            this.ExchangeExcelExportButton.IsEnabled != (i == 17) ||

            this.ExchangeInspectButton.IsEnabled != (i == 17) ||

            this.SettingsStatusButton.IsEnabled != (i == 19) ||

            this.ProfilesSummaryButton.IsEnabled != (i == 2) ||

            this.ProfilesPolicyPageButton.IsEnabled != (i == 2) ||

            this.SupportGuideButton.IsEnabled != (i == 18) ||

            this.SupportLegacyInspectionButton.IsEnabled != (i == 15) ||
            this.MicrosoftAuditSourceCompareButton.IsEnabled != (i == 1) ||
            this.MicrosoftRegistrySourceInspectButton.IsEnabled != (i == 1) ||
            this.MicrosoftSecurityInfInspectButton.IsEnabled != (i == 1) ||
            this.CodeIntegrityCopiedEventButton.IsEnabled != (i == 4) ||

            !this.DashboardReadinessButton.IsEnabled || !this.SecurityInspectionButton.IsEnabled ||

            this.ApplyBlockedButton.IsEnabled || this.ResetBlockedButton.IsEnabled)
        {
            throw new InvalidOperationException("Refined Indigo page navigation violated its safety contract.");
        }
    }

    private void VerifySettingsReportAndCatalog(ApplicationSettingsDraftWindow settingsProbe)
    {
        if (settingsProbe.ReportingCatalogCount != this.records.Count ||

            settingsProbe.ReportingCatalogCount != 342 ||

            !settingsProbe.PreviewCatalogReport().Contains("No effective compliance or enforcement is certified.", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("REV018 real-catalog, unknown-only report preview failed.");
        }

        settingsProbe.SearchInventory("R001");

        if (settingsProbe.VisibleInventoryCount != 1 || !string.Equals(settingsProbe.FirstInventoryId, "R001", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("REV018 original-catalog ID search failed.");
        }

        settingsProbe.SearchInventory("not-a-real-security-rule-2026");

        if (settingsProbe.VisibleInventoryCount != 0)
        {
            throw new InvalidOperationException("REV018 catalog search fabricated a match.");
        }

        settingsProbe.SearchInventory(string.Empty);

        if (settingsProbe.VisibleInventoryCount != 342)
        {
            throw new InvalidOperationException("REV018 catalog search lost source controls.");
        }

        settingsProbe.ResetDraft();

        if (settingsProbe.PreviewDraft() != ApplicationPreferencePreviewCodec.Defaults() ||

            settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException("REV018 app-only defaults reset changed an active preference.");
        }

        settingsProbe.SelectCategory("Security");

        if (!settingsProbe.CurrentStatus.Contains("policy operations remain denied", StringComparison.Ordinal) ||

            settingsProbe.SessionSelection is not null)
        {
            throw new InvalidOperationException("REV018 mandatory security boundary not visible.");
        }
    }

    private void VerifySettingsPreview()
    {
        // REV018 Settings dialog is instantiated without window display or policy side effects.
        var settingsProbe = new ApplicationSettingsDraftWindow(ApplicationPreferencePreviewCodec.Defaults(), this.records);

        try
        {
            VerifySettingsStorageCustody(settingsProbe);
            VerifySettingsCryptoCustody(settingsProbe);
            VerifySettingsDraftImportValidation(settingsProbe);
            this.VerifySettingsReportAndCatalog(settingsProbe);
        }
        finally
        {
            settingsProbe.Close();
        }
    }

    private void VerifySyntheticUiErrorDelivery(Action<bool, string> require)
    {
        int observedAsyncFailure = 0;

        int priorDiagnosticFailures = UiEventBoundary.DiagnosticDeliveryFailures;

        UiEventBoundary.Start(
            () => Task.FromException(new InvalidOperationException("synthetic read-only UI failure")),
            () => observedAsyncFailure++);

        require(observedAsyncFailure == 1 && UiEventBoundary.DiagnosticDeliveryFailures == priorDiagnosticFailures, "async WPF failure and diagnostic delivery");

        UiEventBoundary.Start(
            () => Task.FromException(new InvalidOperationException("synthetic UI notification delivery failure")),
            () => throw new InvalidOperationException("synthetic notification callback failure"));

        require(UiEventBoundary.DiagnosticDeliveryFailures == priorDiagnosticFailures + 1, "failed notification stays within async UI safety boundary");

        require(this.RefreshButton.IsEnabled && string.Equals(this.RefreshButton.Content as string, "Refresh current", StringComparison.Ordinal), "read-only refresh startup state");
    }

    private void VerifyPreviewColumnsAndHelp(Action<bool, string> require)
    {
        // Responsive policy columns must never collapse to illegible slivers at
        // narrower widths or high DPI; horizontal scrolling preserves every field.
        require(
            this.RowsGrid.Columns.Count == 8 &&

            this.RowsGrid.Columns[2].MinWidth >= 210 &&

            this.RowsGrid.Columns[3].MinWidth >= 135 &&

            this.RowsGrid.Columns[4].MinWidth >= 155 &&

            this.RowsGrid.Columns[6].MinWidth >= 180 &&

            this.RowsGrid.Columns[7].MinWidth >= 165,
            "readable responsive policy column minimum widths");

        this.CheckNavigationAndSearch(require);

        require(this.rows.TrueForAll(r => !r.Selected), "no startup selection");

        this.RowsGrid.SelectedItem = null;

        require(!this.MoreInfoLink.IsEnabled, "help no selection disabled");

        this.RowsGrid.SelectedItem = this.rows.Single(r => string.Equals(r.Entry.Id, "A001", StringComparison.Ordinal));

        require(this.MoreInfoLink.IsEnabled && string.Equals(this.SelectedArticle()?.Id, "A001", StringComparison.Ordinal), "exact selected help identity");

        var articleDialog = new HelpTextWindow("A001", this.SelectedArticle()!.Article);

        articleDialog.Close();

        this.RowsGrid.SelectedItem = this.rows.Single(r => string.Equals(r.Entry.Id, "R236", StringComparison.Ordinal));

        require(this.MoreInfoLink.IsEnabled && string.Equals(this.SelectedArticle()?.Id, "R236", StringComparison.Ordinal), "final wave article resolves");

        this.CheckSortedHelpPopupIdentity(require);

        foreach (var row in this.rows)
        {
            this.FilterBox.Text = row.Entry.Id;

            require(this.view.Contains(row), "filtered row present");

            this.RowsGrid.SelectedItem = row;

            require(this.MoreInfoLink.IsEnabled && string.Equals(this.SelectedArticle()?.Id, row.Entry.Id, StringComparison.Ordinal), "filtered help identity");
        }

        this.FilterBox.Text = string.Empty;

        this.view.SortDescriptions.Clear();

        this.CheckPreviewGuideAndNavigation(require);
    }

    private void VerifyCompletedReadOnlyRefresh(Action<bool, string> require)
    {
        // An already-completed refresh must not leave Cancel disabled.
        var completedRefresh = new CancellationTokenSource();

        completedRefresh.Dispose();

        this.activeRefresh = completedRefresh;

        this.RefreshClick(this.RefreshButton, new RoutedEventArgs());

        require(this.RefreshButton.IsEnabled, "completed refresh leaves button enabled");

        this.activeRefresh = null;
    }
}
