// <copyright file="ReadOnlyReportObservationSinglePassContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>All rendered observations must be validated from one bounded immutable snapshot.</summary>
public sealed class ReadOnlyReportObservationSinglePassContracts
{
    private static readonly ReadOnlyAssessmentReportRow[] SafeRows =
    [
        new("R001", "Original known control", "Unknown", null),
        new("R002", "Second known control", "Unknown", null),
    ];

    /// <summary>Rejects surplus rows before a second untrusted entry is admitted.</summary>
    /// <param name="html">True for HTML; false for CSV.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SurplusRowsRejectAtTheFirstUndeclaredEntry(bool html)
    {
        var input = new HostileRows(SafeRows, 1, 2);
        Assert.Throws<InvalidDataException>(() => Render(input, html));
        Assert.Equal(2, input.ItemsVisited);
        Assert.Equal(1, input.Enumerations);
    }

    /// <summary>An incomplete observation enumeration cannot certify a complete report.</summary>
    /// <param name="html">True for HTML; false for CSV.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TruncatedRowsRejectRatherThanExportPartialReport(bool html)
    {
        var input = new HostileRows(SafeRows, 2, 1);
        Assert.Throws<InvalidDataException>(() => Render(input, html));
        Assert.Equal(1, input.ItemsVisited);
        Assert.Equal(1, input.Enumerations);
    }

    /// <summary>A negative Count must fail before invoking the iterator.</summary>
    /// <param name="html">True for HTML; false for CSV.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void NegativeCountRejectsWithoutReadingRows(bool html)
    {
        var input = new HostileRows(SafeRows, -1, 2);
        Assert.Throws<InvalidDataException>(() => Render(input, html));
        Assert.Equal(0, input.ItemsVisited);
        Assert.Equal(0, input.Enumerations);
    }

    /// <summary>A size outside the fixed allowance must fail before reading the hostile source.</summary>
    /// <param name="html">True for HTML; false for CSV.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ExcessiveDeclaredCountRejectsWithoutReadingRows(bool html)
    {
        var input = new HostileRows(SafeRows, 501, 2);
        Assert.Throws<InvalidDataException>(() => Render(input, html));
        Assert.Equal(0, input.ItemsVisited);
        Assert.Equal(0, input.Enumerations);
    }

    /// <summary>The formatter must not re-enumerate and substitute an unvalidated compliance claim.</summary>
    /// <param name="html">True for HTML; false for CSV.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PoisonedSecondEnumerationIsNeverReached(bool html)
    {
        var input = new HostileRows(SafeRows, 1, 1, poisonSecondEnumeration: true);
        string report = Render(input, html);
        Assert.Equal(1, input.Enumerations);
        Assert.Equal(1, input.ItemsVisited);
        Assert.Contains("R001", report, StringComparison.Ordinal);
        Assert.DoesNotContain("Compliant", report, StringComparison.Ordinal);
    }

    /// <summary>Unexpected iterator faults cannot escape as partial, unvalidated output.</summary>
    /// <param name="html">True for HTML; false for CSV.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void IteratorFailureIsExplicitFailClosedDataRejection(bool html)
    {
        var input = new HostileRows(SafeRows, 2, 2, throwAt: 1);
        Assert.Throws<InvalidDataException>(() => Render(input, html));
        Assert.Equal(1, input.ItemsVisited);
        Assert.Equal(1, input.Enumerations);
    }

    private static string Render(IReadOnlyList<ReadOnlyAssessmentReportRow> rows, bool html) =>
        html ? ReadOnlyAssessmentReportFormatter.Html(rows) : ReadOnlyAssessmentReportFormatter.Csv(rows);

    private sealed class HostileRows(
        ReadOnlyAssessmentReportRow[] rows,
        int declaredCount,
        int enumeratedCount,
        bool poisonSecondEnumeration = false,
        int? throwAt = null) : IReadOnlyList<ReadOnlyAssessmentReportRow>
    {
        public int Count => declaredCount;

        public int ItemsVisited { get; private set; }

        public int Enumerations { get; private set; }

        public ReadOnlyAssessmentReportRow this[int index] =>
            throw new InvalidOperationException("Untrusted indexer may not be invoked.");

        public IEnumerator<ReadOnlyAssessmentReportRow> GetEnumerator()
        {
            this.Enumerations++;
            for (int index = 0; index < enumeratedCount; index++)
            {
                if (throwAt == index)
                {
                    throw new InvalidOperationException("Adversarial iterator failed.");
                }

                this.ItemsVisited++;
                if (poisonSecondEnumeration && this.Enumerations > 1)
                {
                    yield return new ReadOnlyAssessmentReportRow(
                        "R001", "Forged compliance record", "Compliant", null);
                }
                else
                {
                    yield return rows[index % rows.Length];
                }
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
