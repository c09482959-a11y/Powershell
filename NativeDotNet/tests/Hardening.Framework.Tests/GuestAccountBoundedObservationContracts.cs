// <copyright file="GuestAccountBoundedObservationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Rejects excessive and faulting Guest-account provider enumerations without granting policy authority.</summary>
public sealed class GuestAccountBoundedObservationContracts
{
    private static readonly AccountObservation Guest = new(
        "S-1-5-21-1-2-3-501", "HOST", Local: true, Disabled: true);

    /// <summary>The maximum bounded observation remains eligible when the sole Guest is valid.</summary>
    [Fact]
    public void ExactlyFourThousandNinetySixRowsAreAdmitted()
    {
        var foreign = new AccountObservation("not-evaluated", "OTHER", Local: false, Disabled: false);
        IEnumerable<AccountObservation?> rows = Enumerable.Repeat<AccountObservation?>(foreign, 4095)
            .Prepend(Guest);
        PolicyObservation observation = GuestAccountReader.Evaluate(rows, "HOST");
        Assert.True(observation.Known);
        Assert.Equal("0", observation.Display);
    }

    /// <summary>Over-limit streams are truncated to a one-past-limit probe and fail closed.</summary>
    [Fact]
    public void OverLimitSourceStopsAtFourThousandNinetySeventhRecord()
    {
        int consumed = 0;
        IEnumerable<AccountObservation?> Excessive()
        {
            yield return Guest;
            consumed++;
            for (int index = 0; index < 10000; index++)
            {
                consumed++;
                yield return new AccountObservation("not-evaluated", "OTHER", Local: false, Disabled: true);
            }
        }

        PolicyObservation observation = GuestAccountReader.Evaluate(Excessive(), "HOST");
        Assert.False(observation.Known);
        Assert.Contains("excessive", observation.Display, StringComparison.Ordinal);
        Assert.Equal(4097, consumed);
    }

    /// <summary>Acquire, advance and disposal faults never escape the conservative identity boundary.</summary>
    /// <param name="stage">Injected enumerator fault point.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void FaultingAccountEnumeratorsReturnUnknown(string stage)
    {
        IEnumerable<AccountObservation?> source = stage switch
        {
            "acquire" => new RejectAcquire(),
            "advance" => FailsDuringNextRecord(),
            "dispose" => new FaultingDisposalSequence<AccountObservation?>([Guest]),
            _ => throw new InvalidOperationException("Unsupported stage."),
        };
        PolicyObservation observation = GuestAccountReader.Evaluate(source, "HOST");
        Assert.False(observation.Known);
        Assert.Contains("unavailable", observation.Display, StringComparison.Ordinal);
    }

    /// <summary>A null enumerable cannot masquerade as a machine with no Guest account.</summary>
    [Fact]
    public void NullProviderIsRejected()
    {
        Assert.Throws<ArgumentNullException>(() => GuestAccountReader.Evaluate(null!, "HOST"));
    }

    private static IEnumerable<AccountObservation?> FailsDuringNextRecord()
    {
        yield return Guest;
        throw new IOException("Synthetic WMI enumeration interrupted.");
    }

    private sealed class RejectAcquire : IEnumerable<AccountObservation?>
    {
        public IEnumerator<AccountObservation?> GetEnumerator() =>
            throw new UnauthorizedAccessException("Synthetic WMI enumeration refused.");

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
