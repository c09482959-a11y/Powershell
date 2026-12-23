// <copyright file="MainWindow.CodeIntegrityCopiedDelta.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;

/// <content>Two copied untrusted Code Integrity XML sources; never live event logs or Windows policy changes.</content>
internal sealed partial class MainWindow
{
    private static void VerifyCopiedCodeIntegrityEventDeltaPreview()
    {
        const string header = "<Event xmlns=\"urn:copy:event\"><System>" +
            "<Provider Name=\"Microsoft-Windows-CodeIntegrity\"/><EventID>";
        const string footer = "</EventID><Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel>" +
            "</System><EventData><Data>DO-NOT-DISCLOSE-IDENTIFIER</Data></EventData></Event>";
        CodeIntegrityCopiedEventDeltaPreview delta = ReadOnlyCodeIntegrityEventDelta.Compare(
            Encoding.UTF8.GetBytes(header + "3076" + footer),
            Encoding.UTF8.GetBytes(header + "3077" + footer));
        var observedFirst = new HandleFileEvidence(71, 4021, 1, 3, new(false, "untrusted"));
        var observedSecond = new HandleFileEvidence(71, 4022, 1, 3, new(false, "untrusted"));
        ReadOnlyCopiedCodeIntegrityPairAdmission.RequireDistinctOpenedFileObjects(observedFirst, observedSecond);
        ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
            observedFirst,
            new byte[] { 1, 2, 3 },
            observedFirst,
            new byte[] { 1, 2, 3 });
        bool sameSourceRejected = false;
        try
        {
            ReadOnlyCopiedCodeIntegrityPairAdmission.RequireDistinctOpenedFileObjects(observedFirst, observedFirst);
        }
        catch (InvalidDataException)
        {
            sameSourceRejected = true;
        }

        string summary = FormatCopiedCodeIntegrityEventDelta(delta);
        if (!sameSourceRejected || delta.Rows.Count != 2 ||
            !summary.Contains("3076: 1 -> 0 (Removed)", StringComparison.Ordinal) ||
            !summary.Contains("3077: 0 -> 1 (Added)", StringComparison.Ordinal) ||
            !summary.Contains("compliance Unknown", StringComparison.Ordinal) ||
            summary.Contains("DO-NOT-DISCLOSE-IDENTIFIER", StringComparison.Ordinal) ||
            delta.MayApply || delta.EffectiveEnforcementKnown ||
            delta.SourceIndependentlyVerified || delta.ComparableTimeWindowsKnown)
        {
            throw new InvalidOperationException("Copied Code Integrity event comparison UI safety check failed.");
        }
    }

    private static string FormatCopiedCodeIntegrityEventDelta(CodeIntegrityCopiedEventDeltaPreview delta)
    {
        ArgumentNullException.ThrowIfNull(delta);
        if (delta.MayApply || delta.EffectiveEnforcementKnown ||
            delta.SourceIndependentlyVerified || delta.ComparableTimeWindowsKnown ||
            delta.Rows.Count > 64)
        {
            throw new InvalidDataException("Unqualified copied event counts cannot authorize policy effects.");
        }

        var report = new StringBuilder(
            "Copied Code Integrity event-ID count comparison (source only). " +
            "Event windows, authenticity, enforcement and compliance Unknown.");
        foreach (CodeIntegrityCopiedEventDeltaRow row in delta.Rows)
        {
            if (row.EventId is < 1 or > 65535 ||
                row.PreviousCount is < 0 or > 32 ||
                row.NextCount is < 0 or > 32 ||
                row.Disposition is not ("Added" or "Removed" or "CountChanged" or "SameCopiedCount"))
            {
                throw new InvalidDataException("Invalid copied event comparison row.");
            }

            report.AppendLine();
            report.Append(row.EventId.ToString(CultureInfo.InvariantCulture));
            report.Append(": ");
            report.Append(row.PreviousCount.ToString(CultureInfo.InvariantCulture));
            report.Append(" -> ");
            report.Append(row.NextCount.ToString(CultureInfo.InvariantCulture));
            report.Append(" (");
            report.Append(row.Disposition);
            report.Append(')');
        }

        return report.ToString();
    }

    private static string ReadAndCompareCopiedCodeIntegritySourceSnapshots(
        string firstPath,
        string secondPath)
    {
        var first = HandleFileInspection.ReadBounded(firstPath, 262144, requireProtectedAcl: false);
        var second = HandleFileInspection.ReadBounded(secondPath, 262144, requireProtectedAcl: false);
        ReadOnlyCopiedCodeIntegrityPairAdmission.RequireDistinctOpenedFileObjects(
            first.Evidence,
            second.Evidence);
        var firstRecheck = HandleFileInspection.ReadBounded(firstPath, 262144, requireProtectedAcl: false);
        var secondRecheck = HandleFileInspection.ReadBounded(secondPath, 262144, requireProtectedAcl: false);
        ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
            first.Evidence,
            first.Content,
            firstRecheck.Evidence,
            firstRecheck.Content);
        ReadOnlyCopiedCodeIntegritySnapshotContinuity.RequireMatchingSourceObservations(
            second.Evidence,
            second.Content,
            secondRecheck.Evidence,
            secondRecheck.Content);
        return FormatCopiedCodeIntegrityEventDelta(
            ReadOnlyCodeIntegrityEventDelta.Compare(first.Content, second.Content));
    }

    private void CompareCopiedCodeIntegrityEventClick(object sender, RoutedEventArgs e) =>
        UiEventBoundary.Start(
            this.CompareCopiedCodeIntegrityEventCoreAsync,
            () => this.SecurityInspectionStatus.Text =
                "Copied Code Integrity source comparison failed unexpectedly; no Windows policy changed.");

    private string? ChooseCopiedCodeIntegrityFile(string title)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = title,
            Filter = "XML files (*.xml)|*.xml",
            CheckFileExists = true,
            Multiselect = false,
        };
        return dialog.ShowDialog(this) == true ? dialog.FileName : null;
    }

    private async Task CompareCopiedCodeIntegrityEventCoreAsync()
    {
        if (this.IndigoNavigation.SelectedIndex != 4)
        {
            return;
        }

        string? priorFile = this.ChooseCopiedCodeIntegrityFile("First copied Code Integrity XML file — source only");
        if (priorFile is null)
        {
            return;
        }

        string? nextFile = this.ChooseCopiedCodeIntegrityFile("Second copied Code Integrity XML file — source only");
        if (nextFile is null)
        {
            return;
        }

        this.CodeIntegrityCopiedEventCompareButton.IsEnabled = false;
        try
        {
            string report = await Task.Run(
                () => ReadAndCompareCopiedCodeIntegritySourceSnapshots(priorFile, nextFile),
                CancellationToken.None).ConfigureAwait(true);
            if (this.IndigoNavigation.SelectedIndex != 4)
            {
                return;
            }

            this.SecurityInspectionStatus.Text =
                "Two copied Code Integrity event ID counts compared; authenticity and enforcement Unknown.";
            MessageBox.Show(this, report, "Copied Code Integrity event-ID counts — read-only");
        }
        catch (Exception error) when (error is IOException or InvalidDataException or
            UnauthorizedAccessException or ArgumentException or InvalidOperationException or
            System.Security.SecurityException or Win32Exception)
        {
            this.SecurityInspectionStatus.Text =
                "Copied Code Integrity XML source comparison rejected; no policy changed.";
            MessageBox.Show(
                this,
                "The selected copied event files are invalid or inaccessible.",
                "Read-only copied event comparison");
        }
        finally
        {
            this.CodeIntegrityCopiedEventCompareButton.IsEnabled = this.IndigoNavigation.SelectedIndex == 4;
        }
    }
}
