// <copyright file="ReadOnlyAssessmentReportFormatterContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Safe read-only reporting without fabricated compliance or uncontrolled output paths.</summary>
public sealed class ReadOnlyAssessmentReportFormatterContracts
{
    /// <summary>Actual catalog inventory remains Unknown until native observations are independently measured.</summary>
    [Fact]
    public void CanonicalCatalogExportsOnlyExplicitUnknowns()
    {
        var catalog = Catalog.LoadEmbedded();
        var rows = ReadOnlyAssessmentReportFormatter.Uninspected(catalog);
        Assert.Equal(342, rows.Count);
        Assert.All(rows, row => Assert.Equal("Unknown", row.ObservationState));
        string html = ReadOnlyAssessmentReportFormatter.Html(rows);
        string csv = ReadOnlyAssessmentReportFormatter.Csv(rows);
        Assert.Contains("no compliance or enforcement certification", csv, StringComparison.Ordinal);
        Assert.Contains("No effective compliance or enforcement is certified.", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.Ordinal);
    }

    /// <summary>HTML output is static and escapes active content in labels and references.</summary>
    [Fact]
    public void UntrustedLabelsAndEvidenceAreEncodedInHtml()
    {
        var rows = new[]
        {
            new ReadOnlyAssessmentReportRow("R001", "<script>alert('x')</script>", "Unknown", "<img onerror=evil()>"),
        };
        string withoutEvidence = ReadOnlyAssessmentReportFormatter.Html(rows);
        Assert.Contains("&lt;script&gt;", withoutEvidence, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", withoutEvidence, StringComparison.Ordinal);
        Assert.DoesNotContain("onerror=evil()", withoutEvidence, StringComparison.Ordinal);
        string withEvidence = ReadOnlyAssessmentReportFormatter.Html(rows, true);
        Assert.Contains("&lt;img onerror=evil()&gt;", withEvidence, StringComparison.Ordinal);
        Assert.DoesNotContain("<img", withEvidence, StringComparison.Ordinal);
    }

    /// <summary>CSV formula beginnings, quotes and multiline data cannot become arbitrary spreadsheet formulas.</summary>
    /// <param name="label">Test input for the documented contract.</param>
    [Theory]
    [InlineData("=SUM(1,1)")]
    [InlineData("+cmd")]
    [InlineData("-1+2")]
    [InlineData("@HYPERLINK(A1)")]
    [InlineData("  =DANGER")]
    public void CsvNeutralizesFormulaPrefixes(string label)
    {
        var rows = new[]
        {
            new ReadOnlyAssessmentReportRow("R001", label, "Manual check", null),
        };
        string csv = ReadOnlyAssessmentReportFormatter.Csv(rows);
        Assert.Contains("\"'" + label + "\"", csv, StringComparison.Ordinal);
    }

    /// <summary>CSV format preserves quote and line-break structure.</summary>
    [Fact]
    public void CsvQuotesMultilineAndDoubleQuotes()
    {
        var rows = new[]
        {
            new ReadOnlyAssessmentReportRow("R001", "Hello,\"World\"\nNext", "Unknown", null),
        };
        string csv = ReadOnlyAssessmentReportFormatter.Csv(rows);
        Assert.Contains("\"Hello,\"\"World\"\"\nNext\"", csv, StringComparison.Ordinal);
        Assert.EndsWith("\r\n", csv, StringComparison.Ordinal);
    }

    /// <summary>A report never silently accepts evidence claiming compliance.</summary>
    /// <param name="state">Test input for the documented contract.</param>
    [Theory]
    [InlineData("Compliant")]
    [InlineData("Pass")]
    [InlineData("Healthy")]
    [InlineData("100%")]
    [InlineData("Enabled")]
    public void UnqualifiedComplianceVerdictsAreRejected(string state)
    {
        var rows = new[]
        {
            new ReadOnlyAssessmentReportRow("R001", "Control", state, null),
        };
        Assert.Throws<InvalidDataException>(() => ReadOnlyAssessmentReportFormatter.Csv(rows));
        Assert.Throws<InvalidDataException>(() => ReadOnlyAssessmentReportFormatter.Html(rows));
    }

    /// <summary>Duplicate and malformed IDs are rejected rather than cross-indexed incorrectly.</summary>
    [Fact]
    public void DuplicateAndMalformedIdsAreRejected()
    {
        var repeated = new[]
        {
            new ReadOnlyAssessmentReportRow("R001", "First", "Unknown", null),
            new ReadOnlyAssessmentReportRow("R001", "Second", "Unknown", null),
        };
        Assert.Throws<InvalidDataException>(() => ReadOnlyAssessmentReportFormatter.Html(repeated));
        var invalid = new[]
        {
            new ReadOnlyAssessmentReportRow("../file", "Traversal", "Unknown", null),
        };
        Assert.Throws<InvalidDataException>(() => ReadOnlyAssessmentReportFormatter.Csv(invalid));
    }

    /// <summary>Untrusted evidence strings remain withheld unless explicitly requested.</summary>
    [Fact]
    public void EvidenceReferencesArePrivateByDefault()
    {
        var rows = new[]
        {
            new ReadOnlyAssessmentReportRow("R001", "Control", "Pending qualification", "SENSITIVE_REF"),
        };
        Assert.DoesNotContain("SENSITIVE_REF", ReadOnlyAssessmentReportFormatter.Csv(rows), StringComparison.Ordinal);
        Assert.Contains("SENSITIVE_REF", ReadOnlyAssessmentReportFormatter.Csv(rows, true), StringComparison.Ordinal);
    }

    /// <summary>Source labels and output rows are always stable regardless of input order.</summary>
    [Fact]
    public void ReportsAreDeterministicallySorted()
    {
        var rows = new[]
        {
            new ReadOnlyAssessmentReportRow("R002", "Second", "Unknown", null),
            new ReadOnlyAssessmentReportRow("R001", "First", "Excluded", null),
        };
        string csv = ReadOnlyAssessmentReportFormatter.Csv(rows);
        Assert.True(csv.IndexOf("\"R001\"", StringComparison.Ordinal) <
            csv.IndexOf("\"R002\"", StringComparison.Ordinal));
    }
}
