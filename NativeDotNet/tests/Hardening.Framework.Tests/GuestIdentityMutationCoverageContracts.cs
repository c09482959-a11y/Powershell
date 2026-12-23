// <copyright file="GuestIdentityMutationCoverageContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Closes surviving native Guest identity mutation gaps with independent framework assertions.</summary>
public sealed class GuestIdentityMutationCoverageContracts
{
    /// <summary>A foreign, nonlocal, administrator, or ordinary account is never the local Guest.</summary>
    /// <param name="local">Whether the record claims to be local.</param>
    /// <param name="domain">Machine identity from the untrusted provider.</param>
    /// <param name="rid">Relative ID of the account.</param>
    [Theory]
    [InlineData(true, "OTHER", 501)]
    [InlineData(false, "HOST", 501)]
    [InlineData(true, "HOST", 500)]
    [InlineData(true, "HOST", 1001)]
    public void NonGuestIdentityNeverBecomesKnown(bool local, string domain, int rid)
    {
        AccountObservation candidate = new(
            "S-1-5-21-1-2-3-" + rid.ToString(System.Globalization.CultureInfo.InvariantCulture),
            domain,
            local,
            Disabled: true);
        PolicyObservation result = GuestAccountReader.Evaluate([candidate], "HOST");
        Assert.False(result.Known);
        Assert.Contains("Unknown", result.Display, StringComparison.Ordinal);
    }

    /// <summary>Malformed local SID parsing must return an explicit unknown observation.</summary>
    [Fact]
    public void MalformedLocalSecurityIdentifierReturnsUnknown()
    {
        AccountObservation invalid = new("INVALID-SID", "HOST", Local: true, Disabled: true);
        PolicyObservation result = GuestAccountReader.Evaluate([invalid], "HOST");
        Assert.False(result.Known);
        Assert.Contains("invalid local SID", result.Display, StringComparison.Ordinal);
    }

    /// <summary>An empty provider result must never be interpreted as disabled Guest state.</summary>
    [Fact]
    public void NoGuestIdentityReturnsUnknown()
    {
        PolicyObservation result = GuestAccountReader.Evaluate(Array.Empty<AccountObservation?>(), "HOST");
        Assert.False(result.Known);
        Assert.Contains("absent", result.Display, StringComparison.Ordinal);
    }

    /// <summary>Duplicated RID-501 rows cannot be admitted as an unambiguous local Guest identity.</summary>
    [Fact]
    public void DuplicateGuestIdentityReturnsUnknown()
    {
        AccountObservation guest = new("S-1-5-21-1-2-3-501", "HOST", Local: true, Disabled: true);
        PolicyObservation result = GuestAccountReader.Evaluate([guest, guest], "HOST");
        Assert.False(result.Known);
        Assert.Contains("ambiguous", result.Display, StringComparison.Ordinal);
    }
}
