// <copyright file="MutationWireContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using Hardening.Domain;
using Hardening.Privileged;
using Xunit;

/// <summary>Exercises the bounded untrusted JSON operation envelope without policy mutations.</summary>
public sealed class MutationWireContracts
{
    private static readonly string[] ExampleIds = Catalog.LoadEmbedded().Take(2).Select(row => row.Id).ToArray();

    /// <summary>Parses the exact schema but does not grant operation authority.</summary>
    [Fact]
    public void ExactWireRemainsBlockedAfterParsing()
    {
        var result = MutationEnvelopeWireParser.Parse(Valid());
        Assert.Equal("Apply", result.Action);
        Assert.True(result.ControlIds is not null && ExampleIds.SequenceEqual(result.ControlIds, StringComparer.Ordinal));
        var inspected = MutationEnvelopeInspector.Inspect(result);
        Assert.True(inspected.StructurallyValid);
        Assert.Contains("no operation may execute", inspected.Blockers[^1], StringComparison.Ordinal);
    }

    /// <summary>Retired Restore requests cannot become reset authority through the native wire parser.</summary>
    [Fact]
    public void RetiredRestoreActionFailsClosed()
    {
        var input = Encoding.UTF8.GetString(Valid());
        var retired = input.Replace("\"Action\":\"Apply\"", "\"Action\":\"Restore\"", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(retired)));
    }

    /// <summary>Even structurally valid Reset intent is never execution authorization.</summary>
    [Fact]
    public void ResetWireRemainsBlockedAfterParsing()
    {
        var input = Encoding.UTF8.GetString(Valid());
        var reset = input.Replace("\"Action\":\"Apply\"", "\"Action\":\"Reset\"", StringComparison.Ordinal);
        var intent = MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(reset));
        Assert.Equal("Reset", intent.Action);
        Assert.True(MutationEnvelopeInspector.Inspect(intent).StructurallyValid);
        Assert.Contains("no operation may execute", MutationEnvelopeInspector.Inspect(intent).Blockers[^1], StringComparison.Ordinal);
    }

    /// <summary>Rejects duplicate JSON properties rather than silently accepting the last value.</summary>
    [Fact]
    public void DuplicateJsonPropertyFailsClosed()
    {
        var original = Encoding.UTF8.GetString(Valid());
        var duplicate = original.Replace("\"Action\":\"Apply\"", "\"Action\":\"Apply\",\"Action\":\"Restore\"", StringComparison.Ordinal);
        Assert.False(string.Equals(original, duplicate, StringComparison.Ordinal));
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(duplicate)));
    }

    /// <summary>Rejects unsupported fields that might otherwise inject privileged options.</summary>
    [Fact]
    public void UnknownJsonPropertyFailsClosed()
    {
        var original = Encoding.UTF8.GetString(Valid());
        var altered = original.Replace("\"Action\":\"Apply\"", "\"Action\":\"Apply\",\"Command\":\"cmd.exe\"", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(altered)));
    }

    /// <summary>Rejects case-variant field names instead of accepting ambiguous representations.</summary>
    [Fact]
    public void LowercaseSchemaPropertyFailsClosed()
    {
        var original = Encoding.UTF8.GetString(Valid());
        var modified = original.Replace("\"Action\"", "\"action\"", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(modified)));
    }

    /// <summary>Rejects missing schema fields.</summary>
    [Fact]
    public void MissingRequiredFieldFailsClosed()
    {
        var original = Encoding.UTF8.GetString(Valid());
        var modified = original.Replace(",\"Action\":\"Apply\"", string.Empty, StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(modified)));
    }

    /// <summary>Rejects oversized envelopes before allocating a JSON tree.</summary>
    [Fact]
    public void OversizedPayloadFailsClosed()
    {
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(new byte[8193]));
    }

    /// <summary>Rejects malformed UTF-8 and truncated JSON.</summary>
    [Fact]
    public void MalformedPayloadFailsClosed()
    {
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse([255, 254, 0]));
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse("{\"Action\":"u8.ToArray()));
    }

    /// <summary>Rejects comments and trailing commas in untrusted input.</summary>
    [Fact]
    public void CommentsAndTrailingCommasFailClosed()
    {
        var original = Encoding.UTF8.GetString(Valid());
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(original.Replace("}", ",}", StringComparison.Ordinal))));
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(original + "//ignored")));
    }

    /// <summary>Rejects numeric and null control identities.</summary>
    [Fact]
    public void WrongControlElementTypeFailsClosed()
    {
        var original = Encoding.UTF8.GetString(Valid());
        var wrongNumber = original.Replace("\"" + ExampleIds[0] + "\"", "45", StringComparison.Ordinal);
        var wrongNull = original.Replace("\"" + ExampleIds[0] + "\"", "null", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(wrongNumber)));
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(wrongNull)));
    }

    /// <summary>Rejects unrecognized and duplicated identities after decoding.</summary>
    [Fact]
    public void InvalidControlsFailClosed()
    {
        var original = Encoding.UTF8.GetString(Valid());
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(original.Replace(ExampleIds[0], "X999", StringComparison.Ordinal))));
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(original.Replace(ExampleIds[1], ExampleIds[0], StringComparison.Ordinal))));
    }

    /// <summary>Rejects unsanctioned operations before forming an inspection object.</summary>
    [Fact]
    public void CommandInjectionActionFailsClosed()
    {
        var original = Encoding.UTF8.GetString(Valid());
        var altered = original.Replace("\"Action\":\"Apply\"", "\"Action\":\"Execute\"", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(altered)));
    }

    /// <summary>Mutating caller bytes after return never creates a successful authorization object.</summary>
    [Fact]
    public void CallerBufferChangeCannotAlterParsedIntent()
    {
        var bytes = Valid();
        var result = MutationEnvelopeWireParser.Parse(bytes);
        Array.Fill(bytes, (byte)0);
        Assert.Equal("Apply", result.Action);
        Assert.Single(MutationEnvelopeInspector.Inspect(result).Blockers);
    }

    private static byte[] Valid() => JsonSerializer.SerializeToUtf8Bytes(
        new
        {
            OperationId = "11111111-1111-4111-8111-111111111111",
            Action = "Apply",
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = ExampleIds,
        });
}
