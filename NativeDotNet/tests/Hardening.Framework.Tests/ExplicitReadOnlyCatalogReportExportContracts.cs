// <copyright file="ExplicitReadOnlyCatalogReportExportContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Only explicitly selected disposable scratch files are written; no host policies.</summary>
public sealed class ExplicitReadOnlyCatalogReportExportContracts
{
    /// <summary>Real original catalog exports 342 unknown rows in nonactive HTML without host scan.</summary>
    [Fact]
    public void ExportsUnknownOnlyHtmlFromRealCatalog()
    {
        InScratch(directory =>
        {
            string target = Path.Combine(directory, "unknown.html");
            ExplicitReadOnlyCatalogReportExport.SaveNew(target, Catalog.LoadEmbedded(), "HTML");
            string html = File.ReadAllText(target);
            Assert.Equal(342, html.Split("<tr><td>", StringSplitOptions.None).Length - 1);
            Assert.Contains("No effective compliance or enforcement is certified.", html, StringComparison.Ordinal);
            Assert.Contains("Unknown", html, StringComparison.Ordinal);
            Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
            Assert.Empty(Directory.GetFiles(directory, "*.report-pending"));
        });
    }

    /// <summary>CSV output remains an Unknown-only read-only inventory and preserves header order.</summary>
    [Fact]
    public void ExportsUnknownOnlyCsvFromRealCatalog()
    {
        InScratch(directory =>
        {
            string target = Path.Combine(directory, "unknown.csv");
            ExplicitReadOnlyCatalogReportExport.SaveNew(target, Catalog.LoadEmbedded(), "CSV");
            string text = File.ReadAllText(target);
            Assert.Contains("no compliance or enforcement certification", text, StringComparison.Ordinal);
            Assert.Contains("\"Control ID\",\"Control name\",\"Observation state\"", text, StringComparison.Ordinal);
            Assert.EndsWith("\r\n", text, StringComparison.Ordinal);
        });
    }

    /// <summary>Preexisting data cannot be overwritten or deleted by an export attempt.</summary>
    [Fact]
    public void NeverOverwritesAnExistingFile()
    {
        InScratch(directory =>
        {
            string target = Path.Combine(directory, "existing.csv");
            File.WriteAllText(target, "original user content");
            Assert.Throws<IOException>(() =>
                ExplicitReadOnlyCatalogReportExport.SaveNew(target, Catalog.LoadEmbedded(), "CSV"));
            Assert.Equal("original user content", File.ReadAllText(target));
            Assert.Single(Directory.GetFiles(directory));
        });
    }

    /// <summary>Unapproved extensions, missing directories and relative paths reject before writes.</summary>
    [Fact]
    public void InvalidDestinationsAreRejected()
    {
        var catalog = Catalog.LoadEmbedded();
        InScratch(directory =>
        {
            Assert.Throws<InvalidDataException>(() =>
                ExplicitReadOnlyCatalogReportExport.SaveNew(Path.Combine(directory, "wrong.exe"), catalog, "CSV"));
            Assert.Throws<InvalidDataException>(() =>
                ExplicitReadOnlyCatalogReportExport.SaveNew(Path.Combine(directory, "unknown.csv"), catalog, "PDF"));
            Assert.Throws<InvalidDataException>(() =>
                ExplicitReadOnlyCatalogReportExport.SaveNew("relative.csv", catalog, "CSV"));
            Assert.Throws<InvalidDataException>(() =>
                ExplicitReadOnlyCatalogReportExport.SaveNew(@"\\server\share\unknown.csv", catalog, "CSV"));
            Assert.Throws<InvalidDataException>(() =>
                ExplicitReadOnlyCatalogReportExport.SaveNew(Path.Combine(directory, "absent", "unknown.csv"), catalog, "CSV"));
            Assert.Empty(Directory.GetFiles(directory));
        });
    }

    /// <summary>Explicit user action is required and this helper cannot target a drive root.</summary>
    [Fact]
    public void RootDirectoryAndMissingInputFailClosed()
    {
        var catalog = Catalog.LoadEmbedded();
        string root = Path.GetPathRoot(AppContext.BaseDirectory)!;
        Assert.Throws<InvalidDataException>(() =>
            ExplicitReadOnlyCatalogReportExport.SaveNew(Path.Combine(root, "unknown.csv"), catalog, "CSV"));
        Assert.Throws<InvalidDataException>(() =>
            ExplicitReadOnlyCatalogReportExport.SaveNew(string.Empty, catalog, "CSV"));
    }

    /// <summary>Device aliases and NTFS alternate data streams are not ordinary local report files.</summary>
    /// <param name="fileName">Unsafe filename to reject before the first write.</param>
    [Theory]
    [InlineData("CON.csv")]
    [InlineData("con.report.csv")]
    [InlineData("NUL.csv")]
    [InlineData("AUX.html")]
    [InlineData("PRN.report.csv")]
    [InlineData("COM1.csv")]
    [InlineData("LPT9.csv")]
    [InlineData("report.csv:unexpected.csv")]
    [InlineData("report.html:unexpected.html")]
    [InlineData("report|extra.csv")]
    public void WindowsSpecialFileNamesAreRejectedWithoutWriting(string fileName)
    {
        InScratch(directory =>
        {
            string filename = Path.Combine(directory, fileName);
            string format = fileName.EndsWith(".html", StringComparison.Ordinal) ? "HTML" : "CSV";
            Assert.Throws<InvalidDataException>(() =>
                ExplicitReadOnlyCatalogReportExport.SaveNew(filename, Catalog.LoadEmbedded(), format));
            Assert.Empty(Directory.GetFiles(directory));
        });
    }

    /// <summary>Alternate spellings of Windows device aliases never become report files.</summary>
    /// <param name="fileName">Reserved NT device alias with an ordinary report extension.</param>
    [Theory]
    [InlineData("CONIN$.csv")]
    [InlineData("conout$.csv")]
    [InlineData("COM¹.csv")]
    [InlineData("COM².csv")]
    [InlineData("COM³.csv")]
    [InlineData("LPT¹.csv")]
    [InlineData("LPT².csv")]
    [InlineData("LPT³.csv")]
    public void ExtendedWindowsDeviceAliasesAreRejectedBeforeAnyWrites(string fileName)
    {
        InScratch(directory =>
        {
            Assert.Throws<InvalidDataException>(() =>
                ExplicitReadOnlyCatalogReportExport.SaveNew(
                    Path.Combine(directory, fileName), Catalog.LoadEmbedded(), "CSV"));
            Assert.Empty(Directory.GetFiles(directory));
        });
    }

    /// <summary>The separate 32-bit protected Program Files directory must never receive exports.</summary>
    [Fact]
    public void ProgramFilesX86IsDeniedEvenWhenTheFileDoesNotExist()
    {
        string protectedFolder = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (string.IsNullOrWhiteSpace(protectedFolder))
        {
            return;
        }

        Assert.Throws<InvalidDataException>(() =>
            ExplicitReadOnlyCatalogReportExport.SaveNew(
                Path.Combine(protectedFolder, "native_unknown_export.csv"),
                Catalog.LoadEmbedded(),
                "CSV"));
    }

    private static void InScratch(Action<string> action)
    {
        string directory = Path.Combine(AppContext.BaseDirectory, "NativeReadOnlyReportExportTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            action(directory);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
