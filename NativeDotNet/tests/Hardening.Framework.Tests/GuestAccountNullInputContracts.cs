// <copyright file="GuestAccountNullInputContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Ensures missing WMI account rows never generate a known guest-state observation.</summary>
public sealed class GuestAccountNullInputContracts
{
    /// <summary>An absent sole account response must remain unknown rather than report a disabled guest.</summary>
    [Fact]
    public void SingleNullAccountObservationRemainsUnknown()
    {
        AccountObservation?[] accounts = [null];
        var observed = GuestAccountReader.Evaluate(accounts, "HOST");
        Assert.False(observed.Known);
        Assert.Contains("invalid local account identity", observed.Display, StringComparison.Ordinal);
    }

    /// <summary>A null row cannot be hidden behind an otherwise valid local Guest SID.</summary>
    [Fact]
    public void KnownGuestFollowedByNullAccountRemainsUnknown()
    {
        AccountObservation?[] accounts =
        [
            new("S-1-5-21-1-2-3-501", "HOST", Local: true, Disabled: true),
            null,
        ];
        var observed = GuestAccountReader.Evaluate(accounts, "HOST");
        Assert.False(observed.Known);
        Assert.Contains("invalid local account identity", observed.Display, StringComparison.Ordinal);
    }
}
