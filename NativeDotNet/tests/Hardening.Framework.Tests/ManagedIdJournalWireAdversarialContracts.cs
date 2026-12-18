// <copyright file="ManagedIdJournalWireAdversarialContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Hardening.Domain;
using Hardening.Persistence;
using Xunit;

/// <summary>Adversarial persisted wire data must be rejected without granting trusted state authority.</summary>
public sealed class ManagedIdJournalWireAdversarialContracts
{
    /// <summary>A valid payload exactly at the wire bound remains readable.</summary>
    [Fact]
    public void ExactMaximumWireLengthIsAcceptedIfTheContentIsValid()
    {
        byte[] valid = ManagedIdJournalCodec.Encode(Idle());
        Assert.True(valid.Length < 32_768);
        var full = new byte[32_768];
        valid.CopyTo(full, 0);
        Array.Fill(full, (byte)' ', valid.Length, full.Length - valid.Length);
        var decoded = ManagedIdJournalCodec.Decode(full);
        Assert.Equal("Idle", decoded.Phase);
    }

    /// <summary>A single byte beyond the maximum size must fail before JSON interpretation.</summary>
    [Fact]
    public void WireLengthOneBytePastMaximumIsRejected()
    {
        byte[] valid = ManagedIdJournalCodec.Encode(Idle());
        var tooLong = new byte[32_769];
        valid.CopyTo(tooLong, 0);
        Array.Fill(tooLong, (byte)' ', valid.Length, tooLong.Length - valid.Length);
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(tooLong));
        Assert.Equal("Managed-ID journal has an invalid length.", error.Message);
    }

    /// <summary>An identity array longer than the canonical catalog is rejected before ID validation.</summary>
    /// <param name="field">The identity field to overfill.</param>
    [Theory]
    [InlineData("ManagedIds")]
    [InlineData("RequestedIds")]
    public void MoreThan342WireIdentitiesCannotBeDecoded(string field)
    {
        string[] catalog = Catalog.LoadEmbedded().Select(x => x.Id).ToArray();
        string value = Encoding.UTF8.GetString(ManagedIdJournalCodec.Encode(new ManagedIdJournal(
            Guid.NewGuid(), 1, "Prepared", catalog, catalog)));
        string fullArray = "[" + string.Join(',', catalog.Select(id => $"\"{id}\"")) + "]";
        Assert.Contains(fullArray, value, StringComparison.Ordinal);
        char quote = (char)34;
        string fieldPrefix = $"{quote}{field}{quote}:";
        string oversizedArray = "[" + string.Join(',', catalog.Append(catalog[0]).Select(id => $"\"{id}\"")) + "]";
        string forged = value.Replace(fieldPrefix + fullArray, fieldPrefix + oversizedArray, StringComparison.Ordinal);
        Assert.NotEqual(value, forged, StringComparer.Ordinal);
        var error = Assert.Throws<InvalidDataException>(
            () => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Invalid managed-ID journal identity array.", error.Message);
    }

    /// <summary>Only the exact pinned property names are accepted, not casing variants.</summary>
    [Fact]
    public void ChangedPropertyCasingIsRejected()
    {
        string json = Wire(Idle());
        string forged = json.Replace("\"ManagedIds\"", "\"managedIds\"", StringComparison.Ordinal);
        Assert.NotEqual(json, forged, StringComparer.Ordinal);
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Duplicate or unknown managed-ID journal property.", error.Message);
    }

    /// <summary>Missing required operation progress is not substituted by default values.</summary>
    [Fact]
    public void MissingPhasePropertyIsRejected()
    {
        string json = Wire(Idle());
        string forged = json.Replace(",\"Phase\":\"Idle\"", string.Empty, StringComparison.Ordinal);
        Assert.NotEqual(json, forged, StringComparer.Ordinal);
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Managed-ID journal schema or catalog identity is invalid.", error.Message);
    }

    /// <summary>An invalid UTF-8 byte sequence is not silently accepted as authoritative JSON.</summary>
    [Fact]
    public void MalformedUtf8CannotBecomeManagedState()
    {
        byte[] valid = ManagedIdJournalCodec.Encode(Idle());
        var bad = valid.Concat(new byte[] { 0xFF }).ToArray();
        Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(bad));
    }

    /// <summary>Null or numeric phase values are not interpreted as a completed transaction.</summary>
    /// <param name="replacement">The invalid JSON primitive.</param>
    [Theory]
    [InlineData("null")]
    [InlineData("1")]
    [InlineData("false")]
    public void NonTextPhaseIsRejected(string replacement)
    {
        string json = Wire(Idle());
        string forged = json.Replace("\"Phase\":\"Idle\"", "\"Phase\":" + replacement, StringComparison.Ordinal);
        Assert.NotEqual(json, forged, StringComparer.Ordinal);
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Managed-ID journal schema or catalog identity is invalid.", error.Message);
    }

    /// <summary>Null or blank operation identity is not a replay or installation authorization.</summary>
    /// <param name="replacement">The invalid JSON identity.</param>
    [Theory]
    [InlineData("null")]
    [InlineData("\"\"")]
    [InlineData("4")]
    public void InvalidOperationIdentityTypeIsRejected(string replacement)
    {
        string json = Wire(Idle());
        string token = "\"OperationId\":";
        int start = json.IndexOf(token, StringComparison.Ordinal);
        Assert.True(start >= 0);
        int oldStart = start + token.Length;
        int oldEnd = json.IndexOf(',', oldStart);
        Assert.True(oldEnd > oldStart);
        string forged = json[..oldStart] + replacement + json[oldEnd..];
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Managed-ID journal schema or catalog identity is invalid.", error.Message);
    }

    /// <summary>Invalid progress cannot be converted into the accepted schema.</summary>
    [Fact]
    public void SequenceBelowOneIsRejectedAfterDecode()
    {
        string json = Wire(Idle());
        string forged = json.Replace("\"Sequence\":1", "\"Sequence\":-1", StringComparison.Ordinal);
        Assert.NotEqual(json, forged, StringComparer.Ordinal);
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Decode(Encoding.UTF8.GetBytes(forged)));
        Assert.Equal("Invalid managed-ID journal operation status.", error.Message);
    }

    private static ManagedIdJournal Idle()
        => new(Guid.NewGuid(), 1, "Idle", Array.Empty<string>(), Array.Empty<string>());

    private static string Wire(ManagedIdJournal state) => Encoding.UTF8.GetString(ManagedIdJournalCodec.Encode(state));
}
