// <copyright file="App.xaml.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Hosts the WPF engineering preview and its explicit self-check entry points.</summary>
internal sealed partial class App : Application
{
    /// <summary>Loads the embedded catalog and dispatches the requested preview or self-check.</summary>
    /// <param name="e">The WPF startup event and command arguments.</param>
    protected override void OnStartup(StartupEventArgs e)
    {
        ArgumentNullException.ThrowIfNull(e);
        base.OnStartup(e);
        try
        {
            var records = Catalog.LoadEmbedded();
            if (e.Args.SequenceEqual(new[] { "--catalog-self-check" }))
            {
                this.Shutdown(records.Count == 342 ? 0 : 1);
                return;
            }

            if (e.Args.SequenceEqual(new[] { "--recovery-self-check" }))
            {
                var a = new string('a', 64);
                var b = new string('b', 64);
                var journal = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, new[] { new CapturedStep("R001", a, b, StepPhase.Captured) }, records).RecordIntent("R001", a);
                var restored = JournalCodec.Decode(JournalCodec.Encode(journal), records);
                this.Shutdown(restored.RequiresReconciliation ? 0 : 1);
                return;
            }

            if (e.Args.SequenceEqual(new[] { "--ui-self-check" }))
            {
                this.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                var window = new MainWindow(records);
                window.CheckPreviewUi();
                window.Close();
                this.Shutdown(0);
                return;
            }

            this.ShutdownMode = ShutdownMode.OnMainWindowClose;
            this.MainWindow = new MainWindow(records);
            this.MainWindow.Show();
        }
        catch (Exception ex) when (ex is System.IO.IOException or System.IO.InvalidDataException or System.Text.Json.JsonException or InvalidOperationException or FormatException or OverflowException or ArgumentException or System.Windows.Markup.XamlParseException)
        {
            if (!e.Args.Contains("--catalog-self-check", StringComparer.Ordinal) && !e.Args.Contains("--recovery-self-check", StringComparer.Ordinal) && !e.Args.Contains("--ui-self-check", StringComparer.Ordinal))
            {
                MessageBox.Show(ex.Message, "Catalog startup failed");
            }

            this.Shutdown(1);
        }
    }
}