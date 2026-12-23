// <copyright file="NetbiosBoundedObservationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Proves NetBIOS adapter enumeration stays bounded and fails closed on broken providers.</summary>
public sealed class NetbiosBoundedObservationContracts
{
    /// <summary>A maximum-size valid observation is admitted without asserting effective enforcement.</summary>
    [Fact]
    public void ExactlySixtyFourUniqueAdaptersRemainReadOnlyEvidence()
    {
        var adapters = Enumerable.Range(0, 64)
            .Select(_ => new AdapterOption(Guid.NewGuid(), 2U));
        PolicyObservation observation = LocalFeatureReader.SummarizeAdapters(adapters);
        Assert.True(observation.Known);
        Assert.Equal("Disabled (64 adapters)", observation.Display);
    }

    /// <summary>Excessive or infinite-like streams terminate after one item beyond the cap.</summary>
    [Fact]
    public void OverflowingStreamStopsAtSixtyFifthAdapter()
    {
        int consumed = 0;
        IEnumerable<AdapterOption> Excessive()
        {
            for (int index = 0; index < 2048; index++)
            {
                consumed++;
                yield return new AdapterOption(Guid.NewGuid(), 2U);
            }
        }

        PolicyObservation observation = LocalFeatureReader.SummarizeAdapters(Excessive());
        Assert.False(observation.Known);
        Assert.Contains("excessive", observation.Display, StringComparison.Ordinal);
        Assert.Equal(65, consumed);
    }

    /// <summary>Faults when acquiring, advancing or disposing the enumerator cannot escape the read boundary.</summary>
    /// <param name="stage">Which synthetic provider operation fails.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void FailingIteratorReturnsUnknown(string stage)
    {
        var adapter = new AdapterOption(Guid.NewGuid(), 2U);
        IEnumerable<AdapterOption> source = stage switch
        {
            "acquire" => new ThrowOnAcquire(),
            "advance" => FailsOnAdvance(adapter),
            "dispose" => new FaultingDisposalSequence<AdapterOption>([adapter]),
            _ => throw new InvalidOperationException("Unrecognized fault."),
        };
        Assert.False(LocalFeatureReader.SummarizeAdapters(source).Known);
    }

    /// <summary>Invalid references do not become a positive native setting observation.</summary>
    [Fact]
    public void NullAdapterRecordCannotBecomeKnown()
    {
        IEnumerable<AdapterOption> source = new AdapterOption[] { null! };
        Assert.False(LocalFeatureReader.SummarizeAdapters(source).Known);
    }

    /// <summary>Null sequence is a programmer error, not a fabricated empty adapter observation.</summary>
    [Fact]
    public void NullSourceIsRejectedBeforeNativeObservation()
    {
        Assert.Throws<ArgumentNullException>(
            () => LocalFeatureReader.SummarizeAdapters(null!));
    }

    private static IEnumerable<AdapterOption> FailsOnAdvance(AdapterOption first)
    {
        yield return first;
        throw new IOException("Synthetic WMI enumerator failure.");
    }

    private sealed class ThrowOnAcquire : IEnumerable<AdapterOption>
    {
        public IEnumerator<AdapterOption> GetEnumerator() =>
            throw new UnauthorizedAccessException("Synthetic WMI enumerator acquisition failure.");

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
