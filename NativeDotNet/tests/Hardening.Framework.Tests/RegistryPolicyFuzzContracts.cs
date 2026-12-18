// <copyright file="RegistryPolicyFuzzContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Windows;
using Xunit;

/// <summary>Deterministic malformed Registry.pol parsing without policy writes.</summary>
public sealed class RegistryPolicyFuzzContracts
{
    /// <summary>Arbitrary mutations of valid policy bytes never cause uncontrolled parser exceptions.</summary>
    [Fact]
    public void MutatedRegistryPolicyIsRejectedOrBounded()
    {
        var row = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal));
        var original = RegistryPolCandidateEncoder.Encode([row], "Computer");
        Assert.Equal(1, RegistryPolicy.Parse(original).RecordCount);
        uint seed = 0x0badcafe;
        for (int sample = 0; sample < 768; sample++)
        {
            var candidate = (byte[])original.Clone();
            int edits = 1 + (int)(Next(ref seed) % 5);
            for (int index = 0; index < edits; index++)
            {
                int position = (int)(Next(ref seed) % (uint)candidate.Length);
                candidate[position] = unchecked((byte)Next(ref seed));
            }

            if (sample % 9 == 0)
            {
                Array.Resize(ref candidate, (int)(Next(ref seed) % (uint)candidate.Length));
            }

            try
            {
                var policy = RegistryPolicy.Parse(candidate);
                Assert.InRange(policy.RecordCount, 0, candidate.Length / 8);
                _ = policy.Observe(row.Key, row.Name);
            }
            catch (InvalidDataException)
            {
                // Rejection is required for unparseable policy bytes.
            }
        }
    }

    private static uint Next(ref uint state)
    {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        return state;
    }
}
