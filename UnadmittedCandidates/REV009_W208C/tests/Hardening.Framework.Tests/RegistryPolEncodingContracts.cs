// <copyright file="RegistryPolEncodingContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Windows;
using Xunit;

/// <summary>Round-trips in-memory native registry policy candidates against the independent parser.</summary>
public sealed class RegistryPolEncodingContracts
{
    private static readonly CatalogEntry[] RegistryEntries = Catalog.LoadEmbedded().Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal)).ToArray();

    /// <summary>Proves all admitted machine-scope catalog target values survive binary round-trip.</summary>
    [Fact]
    public void ComputerRegistryCatalogRoundTripsWithoutWriting()
    {
        var rows = RegistryEntries.Where(row => string.Equals(row.Scope, "Computer", StringComparison.Ordinal)).ToArray();
        Assert.Equal(271, rows.Length);
        var bytes = RegistryPolCandidateEncoder.Encode(rows, "Computer");
        var parsed = RegistryPolicy.Parse(bytes);
        Assert.Equal(rows.Length, parsed.RecordCount);
        foreach (var row in rows)
        {
            var observed = parsed.Observe(row.Key, row.Name);
            Assert.True(observed.Known, row.Id);
            Assert.True(PolicyComparison.Equal(row, observed.Display, row.Value), row.Id);
        }
    }

    /// <summary>Proves all admitted user-scope catalog target values survive binary round-trip.</summary>
    [Fact]
    public void UserRegistryCatalogRoundTripsWithoutWriting()
    {
        var rows = RegistryEntries.Where(row => string.Equals(row.Scope, "User", StringComparison.Ordinal)).ToArray();
        Assert.Equal(16, rows.Length);
        var parsed = RegistryPolicy.Parse(RegistryPolCandidateEncoder.Encode(rows, "User"));
        Assert.Equal(rows.Length, parsed.RecordCount);
        Assert.All(rows, row => Assert.True(PolicyComparison.Equal(row, parsed.Observe(row.Key, row.Name).Display, row.Value), row.Id));
    }

    /// <summary>Checks exact DWORD and string type encoding without coercing their semantics.</summary>
    [Fact]
    public void ExactCatalogRegistryTypesArePreserved()
    {
        Assert.Equal(260, RegistryEntries.Count(row => row.Value.StartsWith("DWORD:", StringComparison.Ordinal)));
        Assert.Equal(27, RegistryEntries.Count(row => row.Value.StartsWith("SZ:", StringComparison.Ordinal)));
        foreach (var row in RegistryEntries)
        {
            var parsed = RegistryPolicy.Parse(RegistryPolCandidateEncoder.Encode(new[] { row }, row.Scope));
            Assert.Equal(row.Value, parsed.Observe(row.Key, row.Name).Display);
        }
    }

    /// <summary>Rejects an altered otherwise valid catalog row rather than trusting caller values.</summary>
    [Fact]
    public void AlteredCatalogValueFailsClosed()
    {
        var row = RegistryEntries[0];
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(new[] { row with { Value = "DWORD:2" } }, row.Scope));
    }

    /// <summary>Rejects altered native registry keys, paths and apparent identities.</summary>
    [Fact]
    public void AlteredPolicyIdentityFailsClosed()
    {
        var row = RegistryEntries[0];
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(new[] { row with { Key = "Software\\Policies\\Injected" } }, row.Scope));
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(new[] { row with { Name = "Other" } }, row.Scope));
    }

    /// <summary>Rejects mixed computer/user scope even if the individual values are legitimate.</summary>
    [Fact]
    public void CrossScopeSelectionFailsClosed()
    {
        var machine = RegistryEntries.First(row => string.Equals(row.Scope, "Computer", StringComparison.Ordinal));
        var user = RegistryEntries.First(row => string.Equals(row.Scope, "User", StringComparison.Ordinal));
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(new[] { machine, user }, "Computer"));
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(new[] { user }, "Computer"));
    }

    /// <summary>Rejects unknown, unsupported and empty scopes and selections.</summary>
    [Fact]
    public void InvalidSelectionsFailClosed()
    {
        var row = RegistryEntries[0];
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(Array.Empty<CatalogEntry>(), "Computer"));
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(new[] { row }, "Machine"));
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(new[] { row }, string.Empty));
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(new[] { Catalog.LoadEmbedded().First(item => !string.Equals(item.Kind, "Registry", StringComparison.Ordinal)) }, "Computer"));
    }

    /// <summary>Rejects duplicate or out-of-order records to avoid ambiguous policy files.</summary>
    [Fact]
    public void RepeatedAndReorderedCatalogRowsFailClosed()
    {
        var first = RegistryEntries[0];
        var second = RegistryEntries[1];
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(new[] { first, first }, first.Scope));
        Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(new[] { second, first }, first.Scope));
    }

    /// <summary>Ensures the generated bytes use Registry.pol format and never claim executable authority.</summary>
    [Fact]
    public void CandidateIsReadOnlyBinaryData()
    {
        var row = RegistryEntries[0];
        var candidate = RegistryPolCandidateEncoder.Encode(new[] { row }, row.Scope);
        Assert.Equal("PReg", System.Text.Encoding.ASCII.GetString(candidate.AsSpan(0, 4)));
        Assert.Equal(1U, System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(candidate.AsSpan(4, 4)));
        Assert.Equal(1, RegistryPolicy.Parse(candidate).RecordCount);
        var declaredMethods = typeof(RegistryPolCandidateEncoder).GetMethods(
            System.Reflection.BindingFlags.DeclaredOnly | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static);
        Assert.Single(declaredMethods);
        Assert.Equal(nameof(RegistryPolCandidateEncoder.Encode), declaredMethods[0].Name);
    }
}
