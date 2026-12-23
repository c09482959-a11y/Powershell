// <copyright file="ReadOnlyCodeIntegrityEventXmlPreviewContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Only copied XML metadata is inventoried; no event service, policy or identity is accessed.</summary>
public sealed class ReadOnlyCodeIntegrityEventXmlPreviewContracts
{
    /// <summary>Copied Code Integrity XML can never certify effective enforcement.</summary>
    [Fact]
    public void BoundedSingleCopiedEventIsUnknownOnly()
    {
        string summary = ReadOnlyCodeIntegrityEventXmlPreview.Summarize(Encoded(Event("3076")));
        Assert.Contains("3076=1", summary, StringComparison.Ordinal);
        Assert.Contains("compliance Unknown", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("Compliant", summary, StringComparison.Ordinal);
    }

    /// <summary>Counts are deterministic, sorted and do not expose source EventData paths or persons.</summary>
    [Fact]
    public void CopiedEventCollectionAggregatesOnlyEventIds()
    {
        string xml = "<Events>" + Event("3077", "<EventData><Data>private-person-path</Data></EventData>") +
            Event("3076") + Event("3077") + "</Events>";
        string summary = ReadOnlyCodeIntegrityEventXmlPreview.Summarize(Encoded(xml));
        Assert.Contains("3076=1; 3077=2", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("private-person-path", summary, StringComparison.Ordinal);
    }

    /// <summary>Foreign providers and channels cannot impersonate Code Integrity source metadata.</summary>
    /// <param name="provider">Source-claimed provider name.</param>
    /// <param name="channel">Source-claimed event channel.</param>
    [Theory]
    [InlineData("Microsoft-Windows-Other", "Microsoft-Windows-CodeIntegrity/Operational")]
    [InlineData("Microsoft-Windows-CodeIntegrity", "System")]
    [InlineData("Microsoft-Windows-CodeIntegrity", "Microsoft-Windows-CodeIntegrity/Debug")]
    public void CopiedForeignProviderOrChannelIsRejected(string provider, string channel)
    {
        string xml = Event("3076").Replace("Microsoft-Windows-CodeIntegrity/Operational", channel, StringComparison.Ordinal)
            .Replace("Name=\"Microsoft-Windows-CodeIntegrity\"", "Name=\"" + provider + "\"", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventXmlPreview.Summarize(Encoded(xml)));
    }

    /// <summary>Malformed, empty and DTD-bearing copies fail closed before inspecting any event payload.</summary>
    /// <param name="xml">Copied unsafe event XML.</param>
    [Theory]
    [InlineData("")]
    [InlineData("<Event")]
    [InlineData("<!DOCTYPE Event [<!ENTITY marker 'unsafe'>]><Event>&marker;</Event>")]
    [InlineData("<Events />")]
    [InlineData("<Unknown />")]
    public void UnsafeOrEmptyCopiedEventXmlIsRejected(string xml)
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventXmlPreview.Summarize(Encoded(xml)));
    }

    /// <summary>Event identifiers must be bounded, positive and invariant decimal integers.</summary>
    /// <param name="id">Source-claimed event identifier.</param>
    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("65536")]
    [InlineData("3 076")]
    [InlineData("not-number")]
    public void UnsafeCopiedEventIdentifiersAreRejected(string id)
    {
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventXmlPreview.Summarize(Encoded(Event(id))));
    }

    /// <summary>Duplicate mandatory System nodes cannot silently select an arbitrary trusted row.</summary>
    [Fact]
    public void DuplicatedCopiedSystemNodeIsRejected()
    {
        string xml = Event("3076").Replace("</Event>", "<System /></Event>", StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventXmlPreview.Summarize(Encoded(xml)));
    }

    /// <summary>Copies with more than 32 events are never partially summarized.</summary>
    [Fact]
    public void MoreThanTheMaximumCopiedEventsIsRejected()
    {
        string xml = "<Events>" + string.Concat(Enumerable.Repeat(Event("3076"), 33)) + "</Events>";
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventXmlPreview.Summarize(Encoded(xml)));
    }

    /// <summary>Unbounded source bytes cannot become an unbounded memory or XML-processing input.</summary>
    [Fact]
    public void OversizedCopiedSourceIsRejected()
    {
        byte[] input = new byte[262145];
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventXmlPreview.Summarize(input));
    }

    /// <summary>Mixed copied XML namespaces cannot impersonate one consistent event source.</summary>
    [Fact]
    public void MixedCopiedEventNamespacesAreRejected()
    {
        string xml = "<Events>" + Event("3076") +
            Event("3077").Replace("urn:copy:event", "urn:other:event", StringComparison.Ordinal) +
            "</Events>";
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventXmlPreview.Summarize(Encoded(xml)));
    }

    private static ReadOnlyMemory<byte> Encoded(string xml) => Encoding.UTF8.GetBytes(xml);

    private static string Event(string id, string extra = "") =>
        "<Event xmlns=\"urn:copy:event\">" +
        "<System><Provider Name=\"Microsoft-Windows-CodeIntegrity\" />" +
        "<EventID>" + id + "</EventID>" +
        "<Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel></System>" +
        extra + "</Event>";
}
