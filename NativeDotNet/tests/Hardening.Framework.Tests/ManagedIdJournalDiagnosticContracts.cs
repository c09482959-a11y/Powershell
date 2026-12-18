// <copyright file="ManagedIdJournalDiagnosticContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Hardening.Domain;
using Hardening.Persistence;
using Xunit;

/// <summary>Mutation-driven tests for bounded native managed-ID journal data parsing.</summary>
public sealed class ManagedIdJournalDiagnosticContracts
{
    private static readonly string[] UnadmittedPolicyIds = ["X999"];

    /// <summary>The encoder explicitly requires a non-null record.</summary>
    [Fact]
    public void MissingRecordHasStableParameterDiagnostic()
    {
        var failure = Assert.Throws<ArgumentNullException>(() => ManagedIdJournalCodec.Encode(null!));
        Assert.Equal("state", failure.ParamName);
    }

    /// <summary>Empty and oversized caller bytes fail before JSON parsing with the same bounded error.</summary>
    [Fact]
    public void InvalidLengthsHaveStableDiagnostics()
    {
        foreach (byte[] bytes in new[] { Array.Empty<byte>(), new byte[32_769] })
        {
            var failure = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(bytes));
            Assert.Equal("Managed-ID journal has an invalid length.", failure.Message);
        }

        var exactLimit = Assert.Throws<InvalidDataException>(
            () => ManagedIdJournalCodec.Decode(new byte[32_768]));
        Assert.Equal("Malformed managed-ID journal.", exactLimit.Message);
    }

    /// <summary>Unexpected deep content must be rejected by the restricted JSON parser depth.</summary>
    [Fact]
    public void DeeplyNestedUnknownInputFailsAtDepthGate()
    {
        string json = Encoding.UTF8.GetString(ManagedIdJournalCodec.Encode(Idle()));
        string nested = "0";
        for (int index = 0; index < 10; index++)
        {
            nested = "[" + nested + "]";
        }

        char quote = (char)34;
        string forged = json[..^1] + $",{quote}Nested{quote}:" + nested + "}";
        var failure = Assert.Throws<InvalidDataException>(
            () => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Malformed managed-ID journal.", failure.Message);
    }

    /// <summary>JSON document roots must be exact objects.</summary>
    [Fact]
    public void ArrayRootHasStableDiagnostic()
    {
        var failure = Assert.Throws<InvalidDataException>(
            () => ManagedIdJournalCodec.Decode("[]"u8.ToArray()));
        Assert.Equal("Managed-ID journal must be an object.", failure.Message);
    }

    /// <summary>Adding any unknown property is a schema error, not an accepted extension.</summary>
    [Fact]
    public void UnknownPropertyHasStableDiagnostic()
    {
        string json = Encoding.UTF8.GetString(ManagedIdJournalCodec.Encode(Idle()));
        char quote = (char)34;
        string forged = json[..^1] + $",{quote}Unexpected{quote}:true}}";
        var failure = Assert.Throws<InvalidDataException>(
            () => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Duplicate or unknown managed-ID journal property.", failure.Message);
    }

    /// <summary>The catalog digest cannot be substituted by a valid-looking arbitrary digest.</summary>
    [Fact]
    public void InvalidCatalogDigestHasExactDiagnostic()
    {
        string json = Encoding.UTF8.GetString(ManagedIdJournalCodec.Encode(Idle()));
        string forged = json.Replace(Catalog.ExpectedHash, new string('0', 64), StringComparison.Ordinal);
        Assert.NotEqual(json, forged, StringComparer.Ordinal);
        var failure = Assert.Throws<InvalidDataException>(
            () => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Managed-ID journal schema or catalog identity is invalid.", failure.Message);
    }

    /// <summary>Both policy identity lists must be JSON arrays and never a primitive.</summary>
    /// <param name="field">The required policy identity field.</param>
    [Theory]
    [InlineData("ManagedIds")]
    [InlineData("RequestedIds")]
    public void NonArrayManagedScopeHasStableDiagnostic(string field)
    {
        string json = Encoding.UTF8.GetString(ManagedIdJournalCodec.Encode(Idle()));
        char q = (char)34;
        string expected = $"{q}{field}{q}:[]";
        Assert.Contains(expected, json, StringComparison.Ordinal);
        string forged = json.Replace(expected, $"{q}{field}{q}:1", StringComparison.Ordinal);
        var failure = Assert.Throws<InvalidDataException>(
            () => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Invalid managed-ID journal identity array.", failure.Message);
    }

    /// <summary>Null array elements cannot become canonical Windows policy identities.</summary>
    [Fact]
    public void NullPolicyElementHasStableDiagnostic()
    {
        string id = Catalog.LoadEmbedded()[0].Id;
        var source = new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", new[] { id }, Array.Empty<string>());
        string json = Encoding.UTF8.GetString(ManagedIdJournalCodec.Encode(source));
        char q = (char)34;
        string forged = json.Replace($"{q}{id}{q}", "null", StringComparison.Ordinal);
        Assert.NotEqual(json, forged, StringComparer.Ordinal);
        var failure = Assert.Throws<InvalidDataException>(
            () => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Invalid managed-ID journal identity.", failure.Message);
    }

    /// <summary>The maximum complete original catalog remains structurally representable, never authoritative.</summary>
    [Fact]
    public void FullCanonical342PolicySetRemainsStructurallyReadable()
    {
        var identities = Catalog.LoadEmbedded().Select(x => x.Id).ToArray();
        Assert.Equal(342, identities.Length);
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", identities, Array.Empty<string>());
        var decoded = ManagedIdJournalCodec.Decode(ManagedIdJournalCodec.Encode(state));
        Assert.Equal(342, decoded.ManagedIds.Count);
        Assert.Empty(decoded.RequestedIds);
    }

    /// <summary>Unknown policy identities fail with a stable canonicality diagnostic.</summary>
    [Fact]
    public void UnknownPolicyIdentityHasStableDiagnostic()
    {
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", UnadmittedPolicyIds, Array.Empty<string>());
        var failure = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Managed-ID journal identities must be unique canonical ordered IDs.", failure.Message);
    }

    /// <summary>Unexpected phase identifiers cannot claim an operation has finished.</summary>
    [Fact]
    public void UnrecognizedPhaseHasStableDiagnostic()
    {
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Restored", Array.Empty<string>(), Array.Empty<string>());
        var failure = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Invalid managed-ID journal operation status.", failure.Message);
    }

    /// <summary>Scope escalation by a requested but unmanaged ID has a precise blocker.</summary>
    [Fact]
    public void UnmanagedRequestedIdentityHasStableDiagnostic()
    {
        var ids = Catalog.LoadEmbedded();
        var state = new ManagedIdJournal(
            Guid.NewGuid(),
            1,
            "Prepared",
            new[] { ids[0].Id },
            new[] { ids[1].Id });
        var failure = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal("Managed-ID journal request exceeds its managed scope.", failure.Message);
    }

    private static ManagedIdJournal Idle()
        => new(Guid.NewGuid(), 1, "Idle", Array.Empty<string>(), Array.Empty<string>());
}
