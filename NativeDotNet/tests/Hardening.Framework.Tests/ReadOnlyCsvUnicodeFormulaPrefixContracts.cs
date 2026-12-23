// <copyright file="ReadOnlyCsvUnicodeFormulaPrefixContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>CSV exports must not treat hidden Unicode prefixes as formula-safe characters.</summary>
public sealed class ReadOnlyCsvUnicodeFormulaPrefixContracts
{
    /// <summary>Formula-like labels need an apostrophe before any hidden or blank prefix.</summary>
    /// <param name="label">Untrusted label with an ignorable prefix.</param>
    [Theory]
    [InlineData("\u00A0=SUM(1,1)")]
    [InlineData("\u2003+SUM(1,1)")]
    [InlineData("\u2028-1+2")]
    [InlineData("\uFEFF@HYPERLINK(A1)")]
    [InlineData("\u200B=1+2")]
    [InlineData("\u2060+1+2")]
    [InlineData("\u202E-1+2")]
    [InlineData("\u0000=1+2")]
    [InlineData("\u000B@HYPERLINK(A1)")]
    [InlineData("\u0085=1+2")]
    [InlineData("\u200D@HYPERLINK(A1)")]
    [InlineData("\u001F-1+2")]
    public void CsvNeutralizesUnicodePrefixedFormulaLabels(string label)
    {
        var rows = new[] { new ReadOnlyAssessmentReportRow("R001", label, "Unknown", null) };
        string csv = ReadOnlyAssessmentReportFormatter.Csv(rows);
        Assert.Contains("\"'" + label + "\"", csv, StringComparison.Ordinal);
        Assert.DoesNotContain("\"" + label + "\"", csv, StringComparison.Ordinal);
    }

    /// <summary>Explicitly included evidence references must receive the same neutralization.</summary>
    /// <param name="reference">Untrusted evidence reference with an ignorable prefix.</param>
    [Theory]
    [InlineData("\u00A0=SUM(1,1)")]
    [InlineData("\u2003+SUM(1,1)")]
    [InlineData("\u2028-1+2")]
    [InlineData("\uFEFF@HYPERLINK(A1)")]
    [InlineData("\u200B=1+2")]
    [InlineData("\u2060+1+2")]
    [InlineData("\u202E-1+2")]
    [InlineData("\u0000=1+2")]
    [InlineData("\u000B@HYPERLINK(A1)")]
    [InlineData("\u0085=1+2")]
    [InlineData("\u200D@HYPERLINK(A1)")]
    [InlineData("\u001F-1+2")]
    public void CsvNeutralizesUnicodePrefixedFormulaReferences(string reference)
    {
        var rows = new[] { new ReadOnlyAssessmentReportRow("R001", "Control", "Unknown", reference) };
        string privateCsv = ReadOnlyAssessmentReportFormatter.Csv(rows);
        Assert.DoesNotContain(reference, privateCsv, StringComparison.Ordinal);
        string explicitCsv = ReadOnlyAssessmentReportFormatter.Csv(rows, includeEvidenceReferences: true);
        Assert.Contains("\"'" + reference + "\"", explicitCsv, StringComparison.Ordinal);
        Assert.DoesNotContain("\"" + reference + "\"", explicitCsv, StringComparison.Ordinal);
    }

    /// <summary>Benign Unicode text remains exactly as supplied without a text-marker addition.</summary>
    /// <param name="label">Source label without formula-like significant character.</param>
    [Theory]
    [InlineData("\u00A0Hello")]
    [InlineData("\u200Bhello")]
    [InlineData("\uFEFFpolicy")]
    [InlineData("\u2060normal")]
    [InlineData("\u2028description")]
    public void CsvPreservesBenignUnicodePrefixedLabels(string label)
    {
        var rows = new[] { new ReadOnlyAssessmentReportRow("R001", label, "Unknown", null) };
        string csv = ReadOnlyAssessmentReportFormatter.Csv(rows);
        Assert.Contains("\"" + label + "\"", csv, StringComparison.Ordinal);
        Assert.DoesNotContain("\"'" + label + "\"", csv, StringComparison.Ordinal);
    }
}
