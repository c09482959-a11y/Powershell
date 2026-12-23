// <copyright file="ApplicationControlIteratorFaultContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Reject broken WDAC/AppLocker read-only iterators without promoting enforcement evidence.</summary>
public sealed class ApplicationControlIteratorFaultContracts
{
    /// <summary>WDAC evidence fails closed at iterator creation, advancement, and disposal.</summary>
    /// <param name="failureStage">Simulated read-only collection failure point.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void WdacBrokenIteratorsReturnUnknownWithoutClaimingEnforcement(string failureStage)
    {
        string result = ReadOnlyApplicationControlInventory.SummarizeWdacCandidateFlags(
            CreateBrokenSequence(false, failureStage));
        Assert.Equal(
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount("WDAC", null),
            result);
        Assert.Contains("effective enforcement Unknown", result, StringComparison.Ordinal);
    }

    /// <summary>AppLocker evidence also fails closed on all three enumerator failure points.</summary>
    /// <param name="failureStage">Simulated read-only collection failure point.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void AppLockerBrokenIteratorsReturnUnknownWithoutClaimingEnforcement(string failureStage)
    {
        string result = ReadOnlyApplicationControlInventory.SummarizeAppLockerCategoryCounts(
            CreateBrokenSequence(1, failureStage));
        Assert.Equal(
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount("AppLocker", null),
            result);
        Assert.Contains("effective enforcement Unknown", result, StringComparison.Ordinal);
    }

    private static IEnumerable<T> CreateBrokenSequence<T>(T initial, string stage) => stage switch
    {
        "acquire" => new ThrowOnAcquire<T>(),
        "advance" => ThrowOnAdvance(initial),
        "dispose" => new FaultingDisposalSequence<T>(new[] { initial }),
        _ => throw new InvalidOperationException("Unsupported iterator fault."),
    };

    private static IEnumerable<T> ThrowOnAdvance<T>(T initial)
    {
        yield return initial;
        throw new InvalidOperationException("Synthetic iterator MoveNext failure.");
    }

    private sealed class ThrowOnAcquire<T> : IEnumerable<T>
    {
        public IEnumerator<T> GetEnumerator() => throw new UnauthorizedAccessException("Synthetic GetEnumerator failure.");

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
