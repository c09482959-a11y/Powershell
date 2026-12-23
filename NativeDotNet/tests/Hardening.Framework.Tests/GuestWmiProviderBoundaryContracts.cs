// <copyright file="GuestWmiProviderBoundaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using System.Management;
using System.Runtime.InteropServices;
using Xunit;

/// <summary>Fault-injects the actual Guest WMI read boundary without changing host account state.</summary>
public sealed class GuestWmiProviderBoundaryContracts
{
    private static readonly AccountObservation Guest = new(
        "S-1-5-21-1-2-3-501", "HOST", Local: true, Disabled: true);

    /// <summary>Admits exactly 4,096 accounts when the single local Guest is unambiguous.</summary>
    [Fact]
    public void ExactlyAtNativeProviderLimitRemainsKnown()
    {
        AccountObservation foreign = new("ignored", "OTHER", Local: false, Disabled: false);
        IEnumerable<AccountObservation?> accounts = Enumerable.Repeat<AccountObservation?>(foreign, 4095).Prepend(Guest);
        PolicyObservation value = GuestAccountReader.ReadFromProvider(() => accounts, "HOST");
        Assert.True(value.Known);
        Assert.Equal("0", value.Display);
    }

    /// <summary>Observations beyond the limit are rejected before any next untrusted record.</summary>
    [Fact]
    public void OnePastNativeLimitFailsClosedAndStops()
    {
        int observed = 0;
        IEnumerable<AccountObservation?> Entries()
        {
            yield return Guest;
            observed++;
            for (int index = 0; index < 10000; index++)
            {
                observed++;
                yield return new AccountObservation("ignored", "OTHER", Local: false, Disabled: true);
            }
        }

        PolicyObservation value = GuestAccountReader.ReadFromProvider(Entries, "HOST");
        Assert.False(value.Known);
        Assert.Contains("limit", value.Display, StringComparison.Ordinal);
        Assert.Equal(4097, observed);
    }

    /// <summary>A missing native result set must not be treated as Guest disabled.</summary>
    [Fact]
    public void MissingNativeResultSetIsUnknown()
    {
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            () => null, "HOST");
        Assert.False(value.Known);
        Assert.Contains("unavailable", value.Display, StringComparison.Ordinal);
    }

    /// <summary>Null account responses are rejected without trusting other rows.</summary>
    [Fact]
    public void NullNativeResultRowIsUnknown()
    {
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            () => [Guest, null], "HOST");
        Assert.False(value.Known);
        Assert.Contains("invalid account query", value.Display, StringComparison.Ordinal);
    }

    /// <summary>A record with an empty native SID is not valid provider evidence.</summary>
    [Fact]
    public void MissingNativeSidIsUnknown()
    {
        var invalid = new AccountObservation(string.Empty, "HOST", Local: true, Disabled: false);
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            () => [invalid], "HOST");
        Assert.False(value.Known);
        Assert.Contains("invalid account query", value.Display, StringComparison.Ordinal);
    }

    /// <summary>Provider enumerator acquisition failures remain nonauthorizing.</summary>
    [Fact]
    public void EnumeratorAcquisitionFaultIsUnknown()
    {
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            () => new RejectAcquire(), "HOST");
        Assert.False(value.Known);
        Assert.Contains("unavailable", value.Display, StringComparison.Ordinal);
    }

    /// <summary>A provider failure during native enumeration never leaks partial Guest state.</summary>
    [Fact]
    public void EnumeratorAdvanceFaultIsUnknown()
    {
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            FailsDuringMoveNext, "HOST");
        Assert.False(value.Known);
        Assert.Contains("unavailable", value.Display, StringComparison.Ordinal);
    }

    /// <summary>An untrusted provider disposal failure invalidates the captured Guest evidence.</summary>
    [Fact]
    public void EnumeratorDisposalFaultIsUnknown()
    {
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            () => new FaultingDisposalSequence<AccountObservation?>([Guest]), "HOST");
        Assert.False(value.Known);
        Assert.Contains("unavailable", value.Display, StringComparison.Ordinal);
    }

    /// <summary>A missing machine identity is never replaced by a synthetic default.</summary>
    [Fact]
    public void InvalidMachineIdentityIsUnknown()
    {
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            () => [Guest], " ");
        Assert.False(value.Known);
        Assert.Contains("invalid machine identity", value.Display, StringComparison.Ordinal);
    }

    /// <summary>A missing provider delegate is rejected before native enumeration.</summary>
    [Fact]
    public void MissingProviderDelegateIsRejected()
    {
        Assert.Throws<ArgumentNullException>(() => GuestAccountReader.ReadFromProvider(null!, "HOST"));
    }

    /// <summary>A legitimately empty native query cannot certify the Guest state.</summary>
    [Fact]
    public void EmptyNativeQueryIsUnknown()
    {
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            Array.Empty<AccountObservation?>, "HOST");
        Assert.False(value.Known);
        Assert.Contains("absent", value.Display, StringComparison.Ordinal);
    }

    /// <summary>An invalid host identity must reject before invoking the untrusted native provider.</summary>
    [Fact]
    public void InvalidMachineIdentityNeverInvokesProvider()
    {
        int invocations = 0;
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            () =>
            {
                invocations++;
                return [Guest];
            },
            " ");
        Assert.False(value.Known);
        Assert.Equal(0, invocations);
    }

    /// <summary>An invalid, null native enumerator is not permitted to expose a known account state.</summary>
    [Fact]
    public void NullNativeEnumeratorReturnsUnknown()
    {
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            () => new NullEnumeratorSource(), "HOST");
        Assert.False(value.Known);
        Assert.Contains("unavailable", value.Display, StringComparison.Ordinal);
    }

    /// <summary>Recoverable native provider exceptions must all remain read-only and unknown.</summary>
    /// <param name="kind">Which recoverable exception to inject at provider acquisition.</param>
    [Theory]
    [InlineData("management")]
    [InlineData("com")]
    [InlineData("unauthorized")]
    [InlineData("security")]
    [InlineData("io")]
    [InlineData("invalid-operation")]
    [InlineData("not-supported")]
    public void NativeProviderFailuresDoNotBecomeKnown(string kind)
    {
        PolicyObservation value = GuestAccountReader.ReadFromProvider(
            () => throw CreateProviderFault(kind), "HOST");
        Assert.False(value.Known);
        Assert.Contains("unavailable", value.Display, StringComparison.Ordinal);
    }

    private static Exception CreateProviderFault(string kind) => kind switch
    {
        "management" => new ManagementException("Test WMI failure."),
        "com" => Marshal.GetExceptionForHR(unchecked((int)0x80004005)) ??
            new InvalidOperationException("Test COM failure synthesis unavailable."),
        "unauthorized" => new UnauthorizedAccessException("Test native access failure."),
        "security" => new System.Security.SecurityException("Test WMI security failure."),
        "io" => new IOException("Test provider enumeration failure."),
        "invalid-operation" => new InvalidOperationException("Test enumerator failure."),
        "not-supported" => new NotSupportedException("Test unsupported WMI provider."),
        _ => throw new ArgumentException("Unknown test fault kind.", nameof(kind)),
    };

    private static IEnumerable<AccountObservation?> FailsDuringMoveNext()
    {
        yield return Guest;
        throw Marshal.GetExceptionForHR(unchecked((int)0x80004005)) ??
            new InvalidOperationException("Test provider COM fault synthesis unavailable.");
    }

    private sealed class NullEnumeratorSource : IEnumerable<AccountObservation?>
    {
        public IEnumerator<AccountObservation?> GetEnumerator() => null!;

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    private sealed class RejectAcquire : IEnumerable<AccountObservation?>
    {
        public IEnumerator<AccountObservation?> GetEnumerator() =>
            throw new UnauthorizedAccessException("Test enumerator acquisition denied.");

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
