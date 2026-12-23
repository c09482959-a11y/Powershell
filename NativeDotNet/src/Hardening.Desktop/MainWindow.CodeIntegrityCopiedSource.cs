// <copyright file="MainWindow.CodeIntegrityCopiedSource.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows;

/// <content>Copied Code Integrity XML evidence only; never performs live observation or policy mutation.</content>
internal sealed partial class MainWindow
{
    private static void VerifyCopiedCodeIntegrityEventPreview()
    {
        const string xml = "<Event xmlns=\"urn:copy:event\"><System>" +
            "<Provider Name=\"Microsoft-Windows-CodeIntegrity\"/>" +
            "<EventID>3076</EventID><Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel>" +
            "</System><EventData><Data>PRIVATE-PATH-NOT-TO-RENDER</Data></EventData></Event>";
        string summary = ReadOnlyCodeIntegrityEventXmlPreview.Summarize(Encoding.UTF8.GetBytes(xml));
        if (!summary.Contains("3076=1", StringComparison.Ordinal) ||
            !summary.Contains("compliance Unknown", StringComparison.Ordinal) ||
            summary.Contains("PRIVATE-PATH-NOT-TO-RENDER", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Code Integrity copied-source WPF safety proof failed.");
        }
    }

    private void InspectCopiedCodeIntegrityEventClick(object sender, RoutedEventArgs e) =>
        UiEventBoundary.Start(
            this.InspectCopiedCodeIntegrityEventCoreAsync,
            () => this.SecurityInspectionStatus.Text =
                "Copied Code Integrity XML inspection failed; Windows policy was not changed.");

    private async Task InspectCopiedCodeIntegrityEventCoreAsync()
    {
        if (this.IndigoNavigation.SelectedIndex != 4)
        {
            return;
        }

        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Inspect copied Code Integrity event XML (read-only)",
            Filter = "XML files (*.xml)|*.xml",
            CheckFileExists = true,
            Multiselect = false,
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        this.CodeIntegrityCopiedEventButton.IsEnabled = false;
        try
        {
            string summary = await Task.Run(
                () =>
                {
                    var snapshot = HandleFileInspection.ReadBounded(
                        dialog.FileName, 262144, requireProtectedAcl: false);
                    return ReadOnlyCodeIntegrityEventXmlPreview.Summarize(snapshot.Content);
                },
                CancellationToken.None).ConfigureAwait(true);

            if (this.IndigoNavigation.SelectedIndex != 4)
            {
                return;
            }

            this.SecurityInspectionStatus.Text = summary;
            MessageBox.Show(this, summary, "Copied event IDs only — authenticity Unknown");
        }
        catch (Exception error) when (error is IOException or InvalidDataException or
            UnauthorizedAccessException or ArgumentException or InvalidOperationException or
            System.Security.SecurityException or Win32Exception)
        {
            this.SecurityInspectionStatus.Text =
                "Copied Code Integrity XML rejected or inaccessible; no policy changes.";
            MessageBox.Show(this, "Untrusted copied event XML could not be safely inspected.", "Read-only source inspection");
        }
        finally
        {
            this.CodeIntegrityCopiedEventButton.IsEnabled = this.IndigoNavigation.SelectedIndex == 4;
        }
    }
}
