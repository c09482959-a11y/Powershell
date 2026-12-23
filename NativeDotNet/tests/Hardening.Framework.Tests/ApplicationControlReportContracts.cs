// <copyright file="ApplicationControlReportContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Tests the WPF-bound native App Control report without privileged policy writes.</summary>
public sealed class ApplicationControlReportContracts
{
    /// <summary>The four original observations and four candidate summaries remain visible.</summary>
    [Fact]
    public void OriginalAppControlIndicatorsAndCapacityAreVisibleInOneReadOnlyReport()
    {
        var report = ReadOnlyApplicationControlReport.Read();
        Assert.Equal(9, report.Count);
        Assert.Equal(ReadinessProbes.ReadApplicationControl(), report.Take(4).ToArray());
        Assert.StartsWith("WDAC on-disk or registry rule candidates:", report[5], StringComparison.Ordinal);
        Assert.StartsWith("AppLocker on-disk or registry rule candidates:", report[6], StringComparison.Ordinal);
        Assert.StartsWith("Code Integrity Operational event-log capacity:", report[8], StringComparison.Ordinal);
        Assert.Contains("effective enforcement Unknown", report[8], StringComparison.Ordinal);
    }

    /// <summary>A second nonprivileged inspection cannot turn an unknown into an approval.</summary>
    [Fact]
    public void ReportNeverInfersEffectiveEnforcementOrCompliance()
    {
        var first = ReadOnlyApplicationControlReport.Read();
        var second = ReadOnlyApplicationControlReport.Read();
        Assert.Equal(9, first.Count);
        Assert.Equal(9, second.Count);
        Assert.Contains("effective enforcement Unknown", first[8], StringComparison.Ordinal);
        Assert.Contains("effective enforcement Unknown", second[8], StringComparison.Ordinal);
        Assert.Contains("compliance: Unknown", first[7], StringComparison.Ordinal);
    }

    /// <summary>Only literal, bounded native source identities produce candidate observations.</summary>
    /// <param name="kind">Original source designation.</param>
    /// <param name="count">Bounded candidate count, not proven policy enforcement.</param>
    [Theory]
    [InlineData("WDAC", 0)]
    [InlineData("WDAC", 1)]
    [InlineData("WDAC", 64)]
    [InlineData("AppLocker", 0)]
    [InlineData("AppLocker", 1)]
    [InlineData("AppLocker", 64)]
    public void BoundedCandidateCountCannotConferEnforcement(string kind, int count)
    {
        Assert.Equal(
            kind + " on-disk or registry rule candidates: " +
            count.ToString(System.Globalization.CultureInfo.InvariantCulture) +
            " (presence observation only; actual effective enforcement Unknown).",
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount(kind, count));
    }

    /// <summary>Missing and overflowing inventory counts fail closed and never claim disabled rules.</summary>
    /// <param name="kind">Approved source designation.</param>
    /// <param name="count">Untrusted candidate count.</param>
    [Theory]
    [InlineData("WDAC", null)]
    [InlineData("WDAC", -1)]
    [InlineData("WDAC", 65)]
    [InlineData("AppLocker", null)]
    [InlineData("AppLocker", -1)]
    [InlineData("AppLocker", 65)]
    public void UnboundedOrMissingCandidatesRemainUnknown(string kind, int? count)
    {
        Assert.Equal(
            kind + " on-disk or registry rule candidates: Unknown (missing, ambiguous or inaccessible); effective enforcement Unknown.",
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount(kind, count));
    }

    /// <summary>Unknown source names must not be reported as trusted App Control evidence.</summary>
    /// <param name="kind">Unapproved caller-supplied source name.</param>
    [Theory]
    [InlineData("")]
    [InlineData("wdac")]
    [InlineData("Windows Defender")]
    [InlineData(null)]
    public void UnsupportedCandidateSourcesCannotBeReported(string? kind)
    {
        var failure = Assert.Throws<ArgumentException>(
            () => ReadOnlyApplicationControlInventory.SummarizeCandidateCount(kind!, 0));
        Assert.Equal("kind", failure.ParamName);
    }

    /// <summary>Synthetic WDAC candidate counts must remain bounded and nonauthorizing.</summary>
    /// <param name="number">Number of ordinary synthetic entries.</param>
    /// <param name="valid">Whether the count fits the admitted range.</param>
    [Theory]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(63, true)]
    [InlineData(64, true)]
    [InlineData(65, false)]
    public void WdacSyntheticPopulationHasBoundedProvenance(int number, bool valid)
    {
        string expected = ReadOnlyApplicationControlInventory.SummarizeCandidateCount("WDAC", valid ? number : null);
        Assert.Equal(expected, ReadOnlyApplicationControlInventory.SummarizeWdacCandidateFlags(
            Enumerable.Repeat(false, number)));
    }

    /// <summary>Symbolic links must never count as admitted WDAC policy evidence.</summary>
    [Fact]
    public void WdacReparseCandidateForcesUnknown()
    {
        Assert.Equal(
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount("WDAC", null),
            ReadOnlyApplicationControlInventory.SummarizeWdacCandidateFlags([false, true, false]));
    }

    /// <summary>Oversized synthetic enumerations stop at one beyond the admitted cap.</summary>
    [Fact]
    public void WdacOverLimitSourceStopsAtSixtyFive()
    {
        int examined = 0;
        IEnumerable<bool> MoreThanLimit()
        {
            for (int index = 0; index < 1024; index++)
            {
                examined++;
                yield return false;
            }
        }

        Assert.Equal(
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount("WDAC", null),
            ReadOnlyApplicationControlInventory.SummarizeWdacCandidateFlags(MoreThanLimit()));
        Assert.Equal(65, examined);
    }

    /// <summary>Null observation sequences must not be accepted as empty candidate lists.</summary>
    [Fact]
    public void NullWdacCandidateSequenceIsRejected()
    {
        Assert.Throws<ArgumentNullException>(
            () => ReadOnlyApplicationControlInventory.SummarizeWdacCandidateFlags(null!));
    }

    /// <summary>Synthetic AppLocker categories must count without granting policy status.</summary>
    /// <param name="count">One category's simulated rule population.</param>
    /// <param name="valid">Whether this category fits the cap.</param>
    [Theory]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(64, true)]
    [InlineData(-1, false)]
    [InlineData(65, false)]
    public void AppLockerSyntheticCategoryHasBoundedProvenance(int count, bool valid)
    {
        Assert.Equal(
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount("AppLocker", valid ? count : null),
            ReadOnlyApplicationControlInventory.SummarizeAppLockerCategoryCounts([count]));
    }

    /// <summary>Cross-category totals cannot exceed the same bounded admission threshold.</summary>
    [Fact]
    public void AppLockerCrossCategorySumIsBouned()
    {
        Assert.Equal(
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount("AppLocker", 64),
            ReadOnlyApplicationControlInventory.SummarizeAppLockerCategoryCounts([20, 44]));
        Assert.Equal(
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount("AppLocker", null),
            ReadOnlyApplicationControlInventory.SummarizeAppLockerCategoryCounts([20, 45]));
    }

    /// <summary>Too many category populations cannot be fabricated by arbitrary callers.</summary>
    [Fact]
    public void AppLockerUnexpectedSixthCategoryIsUnknown()
    {
        Assert.Equal(
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount("AppLocker", null),
            ReadOnlyApplicationControlInventory.SummarizeAppLockerCategoryCounts([0, 0, 0, 0, 0, 1]));
    }

    /// <summary>Null rule populations must not become evidence of zero rules.</summary>
    [Fact]
    public void NullAppLockerCategorySequenceIsRejected()
    {
        Assert.Throws<ArgumentNullException>(
            () => ReadOnlyApplicationControlInventory.SummarizeAppLockerCategoryCounts(null!));
    }

    /// <summary>The five Windows AppLocker rule hives are a fixed native read contract.</summary>
    [Fact]
    public void AppLockerCanonicalRegistryCategoriesAreCompleteAndUnchanged()
    {
        var field = typeof(ReadOnlyApplicationControlInventory).GetField(
            "AppLockerCategories",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        Assert.NotNull(field);
        string[] categories = Assert.IsType<string[]>(field.GetValue(null));
        Assert.Equal(5, categories.Length);
        Assert.Equal("Exe,Dll,Msi,Script,Appx", string.Join(",", categories));
    }

    /// <summary>The fifth valid category is admitted; the sixth was already tested as invalid.</summary>
    [Fact]
    public void ExactlyFiveAppLockerCategoriesWithBoundedValuesAreAdmitted()
    {
        const string first =
            "AppLocker on-disk or registry rule candidates: 15 (presence observation only; actual effective enforcement Unknown).";
        const string second =
            "AppLocker on-disk or registry rule candidates: 0 (presence observation only; actual effective enforcement Unknown).";
        Assert.Equal(first, ReadOnlyApplicationControlInventory.SummarizeAppLockerCategoryCounts(
            [1, 2, 3, 4, 5]));
        Assert.Equal(second, ReadOnlyApplicationControlInventory.SummarizeAppLockerCategoryCounts(
            [0, 0, 0, 0, 0]));
    }
}
