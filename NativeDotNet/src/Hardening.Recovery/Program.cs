// <copyright file="Program.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

using System.Text.Json;
using Hardening.Domain;
using Hardening.Persistence;
using Hardening.Windows;

try
{
    var catalog = Catalog.LoadEmbedded();
    if (args.SequenceEqual(new[] { "--self-check" }))
    {
        var a = new string('a', 64);
        var b = new string('b', 64);
        var j = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, [new CapturedStep("R001", a, b, StepPhase.Captured)], catalog).RecordIntent("R001", a);
        var restored = JournalCodec.Decode(JournalCodec.Encode(j), catalog);
        if (!restored.RequiresReconciliation)
        {
            return 1;
        }

        Console.WriteLine(new System.Resources.ResourceManager("Hardening.Recovery.Messages", typeof(Program).Assembly).GetString("SelfCheckPassed", System.Globalization.CultureInfo.CurrentUICulture));
        return 0;
    }

    if (args.Length == 2 && string.Equals(args[0], "--inspect-operation-journal-copy", StringComparison.Ordinal))
    {
        // A copied historical journal is untrusted data. Same-handle bounded read,
        // structural validation, sanitized output; no mutation or recovery authority.
        var copy = HandleFileInspection.ReadBounded(
            args[1], LegacyOperationJournalInspection.MaximumBytes, requireProtectedAcl: false);
        var historical = LegacyOperationJournalInspection.Inspect(copy.Content);
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            historical.OperationId,
            historical.Operation,
            historical.Phase,
            historical.CompletedPolicyCount,
            historical.Sequence,
            historical.UpdatedUtc,
            PolicyCount = historical.PolicyIds.Count,
            historical.ReportsCompletion,
            historical.RequiresLegacyRecoveryReview,
            SourceSha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(copy.Content)),
            TrustValidated = false,
            HistoryAuthenticated = false,
            RestorationAuthorized = false,
            DefaultResetAuthorized = false,
            Status = "Read-only historical snapshot. Existing legacy recovery remains separate.",
        }));
        return 0;
    }

    if (args.Length == 2 && string.Equals(args[0], "--inspect-operation-history-bundle-copy", StringComparison.Ordinal))
    {
        // Offline JSON-lines interchange of copied historical snapshots, not
        // an authenticated original journal or any permission to restore.
        var copied = HandleFileInspection.ReadBounded(
            args[1], LegacyOperationJournalHistoryBundleInspection.MaximumBytes, requireProtectedAcl: false);
        var history = LegacyOperationJournalHistoryBundleInspection.Inspect(copied.Content);
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            history.Latest.OperationId,
            history.Latest.Operation,
            history.Latest.Phase,
            history.Latest.CompletedPolicyCount,
            history.Latest.Sequence,
            PolicyCount = history.Latest.PolicyIds.Count,
            history.VerifiedRecordCount,
            history.ReportsCompletion,
            history.ReportsBlocked,
            history.Latest.RequiresLegacyRecoveryReview,
            SourceSha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(copied.Content)),
            SourceFormat = "offline-json-lines-not-original-journal-storage",
            TrustValidated = false,
            HistoryAuthenticated = false,
            RestorationAuthorized = false,
            DefaultResetAuthorized = false,
            Status = "Read-only copied legacy journal history. No original state or settings modified.",
        }));
        return 0;
    }

    if (args.Length != 2 || args[0] is not ("--inspect-legacy-copy" or "--inspect-typed-copy"))
    {
        await Console.Error.WriteLineAsync("Usage: WindowsSecurityHardening.RecoveryInspector --inspect-legacy-copy|--inspect-typed-copy <copied XML file> OR --inspect-operation-journal-copy <copied JSON file> OR --inspect-operation-history-bundle-copy <offline JSONL bundle>").ConfigureAwait(false);
        await Console.Error.WriteLineAsync("Read-only inspection; never grants restoration authority.").ConfigureAwait(false);
        return 2;
    }

    var read = HandleFileInspection.ReadBounded(args[1], 8_000_000, requireProtectedAcl: false);
    using var stream = new MemoryStream(read.Content, writable: false);
    var header = LegacyStateInspection.Inspect(stream, catalog);
    if (string.Equals(args[0], "--inspect-typed-copy", StringComparison.Ordinal))
    {
        var report = LegacyPriorReport.Inspect(read.Content, catalog);
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            header.Schema,
            header.Pending,
            header.ManagedCount,
            report.SourceSha256,
            InspectedPriorCount = report.Items.Count(r => r.Inspected),
            UnresolvedPriorCount = report.Items.Count(r => !r.Inspected),
            report.RegistryPriorCount,
            report.ComplexPriorCount,
            PriorDispositions = report.Items,
            RestorationAuthorized = false,
            TrustValidated = false,
            Status = "Typed inspection subset; not migration or restoration proof",
        }));
        return 0;
    }

    var reconciliation = SelectionReconciliation.Build(catalog, header.DesiredIds.ToHashSet(StringComparer.Ordinal), header.ManagedIds.ToHashSet(StringComparer.Ordinal), header.Pending, Environment.OSVersion.Version.Build);
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        header.Schema,
        header.CatalogHash,
        header.Pending,
        header.ManagedCount,
        header.DesiredCount,
        SelectedNewCount = reconciliation.Controls.Count(r => r.Disposition == PlannedDisposition.NewlySelected),
        SelectedPreviouslyManagedCount = reconciliation.Controls.Count(r => r.Disposition == PlannedDisposition.PreviouslyManagedSelected),
        RemovedManagedCount = reconciliation.Controls.Count(r => r.Disposition == PlannedDisposition.RestorePreviouslyManaged),
        reconciliation.Blockers,
        RestorationAuthorized = false,
        TrustValidated = false,
        Status = "Metadata inspection only",
    }));
    return 0;
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or InvalidOperationException or ArgumentException or System.Xml.XmlException or System.Security.SecurityException or System.ComponentModel.Win32Exception)
{
    await Console.Error.WriteLineAsync("State inspection failed; no changes made.").ConfigureAwait(false);
    return 3;
}