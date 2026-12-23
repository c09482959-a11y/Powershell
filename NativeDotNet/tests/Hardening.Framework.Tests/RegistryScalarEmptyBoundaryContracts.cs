// <copyright file="RegistryScalarEmptyBoundaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Rejects empty, malformed and out-of-range numeric observations without exposing rejected values.</summary>
public sealed class RegistryScalarEmptyBoundaryContracts
{
    /// <summary>Invalid or out-of-range input fails without returning the rejected parsed number.</summary>
    /// <param name="input">The untrusted unsigned value text.</param>
    /// <param name="bits">The native registry width.</param>
    [Theory]
    [InlineData("", 32)]
    [InlineData("", 64)]
    [InlineData("0x", 32)]
    [InlineData("0X", 64)]
    [InlineData(" ", 32)]
    [InlineData(" 1", 64)]
    [InlineData("-1", 32)]
    [InlineData("0x-", 64)]
    [InlineData("0x100000000", 32)]
    [InlineData("18446744073709551616", 64)]
    public void RejectedUnsignedInputLeavesOutParameterZero(string input, int bits)
    {
        Assert.False(RegistryPolicyScalar.TryUnsigned(input, bits, out ulong number));
        Assert.Equal(0UL, number);
    }
}
