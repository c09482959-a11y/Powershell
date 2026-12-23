// <copyright file="ReadOnlyCodeIntegrityEventDeltaContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Copied Code Integrity evidence comparisons retain source identity and reject unsafe XML.</summary>
public sealed class ReadOnlyCodeIntegrityEventDeltaContracts
{
    /// <summary>Copied ID inventories remain sorted, read-only and never disclose EventData.</summary>
    [Fact]
    public void CopiedEventCountsAreImmutableAndSorted()
    {
        IReadOnlyDictionary<int, int> counts = ReadOnlyCodeIntegrityEventXmlPreview.CountEventIds(
            Encode("<Events>" + Event(3077, "<EventData><Data>PRIVATE-PATH</Data></EventData>") +
                Event(3076) + Event(3077) + "</Events>"));
        Assert.Equal(2, counts.Count);
        Assert.Equal(3076, counts.Keys.First());
        Assert.Equal(3077, counts.Keys.Last());
        Assert.Equal(1, counts[3076]);
        Assert.Equal(2, counts[3077]);
        var writeable = Assert.IsAssignableFrom<IDictionary<int, int>>(counts);
        Assert.Throws<NotSupportedException>(() => writeable.Add(3078, 1));
        string summary = ReadOnlyCodeIntegrityEventXmlPreview.Summarize(
            Encode("<Events>" + Event(3077, "<EventData><Data>PRIVATE-PATH</Data></EventData>") + "</Events>"));
        Assert.DoesNotContain("PRIVATE-PATH", summary, StringComparison.Ordinal);
    }

    /// <summary>Added, removed and changed copied ID counts never imply an event chronology.</summary>
    [Fact]
    public void CopiedEventDeltaIsBoundedSortedAndExplicitlyNonAuthorizing()
    {
        var old = Encode("<Events>" + Event(3076) + Event(3077) + "</Events>");
        var current = Encode("<Events>" + Event(3077) + Event(3077) + Event(3089) + "</Events>");
        CodeIntegrityCopiedEventDeltaPreview delta = ReadOnlyCodeIntegrityEventDelta.Compare(old, current);
        Assert.Equal(3, delta.Rows.Count);
        Assert.Equal(3076, delta.Rows[0].EventId);
        Assert.Equal(1, delta.Rows[0].PreviousCount);
        Assert.Equal(0, delta.Rows[0].NextCount);
        Assert.Equal("Removed", delta.Rows[0].Disposition);
        Assert.Equal(3077, delta.Rows[1].EventId);
        Assert.Equal(1, delta.Rows[1].PreviousCount);
        Assert.Equal(2, delta.Rows[1].NextCount);
        Assert.Equal("CountChanged", delta.Rows[1].Disposition);
        Assert.Equal(3089, delta.Rows[2].EventId);
        Assert.Equal(0, delta.Rows[2].PreviousCount);
        Assert.Equal(1, delta.Rows[2].NextCount);
        Assert.Equal("Added", delta.Rows[2].Disposition);
        Assert.False(delta.MayApply);
        Assert.False(delta.SourceIndependentlyVerified);
        Assert.False(delta.EffectiveEnforcementKnown);
        Assert.False(delta.ComparableTimeWindowsKnown);
    }

    /// <summary>The same metadata counts do not prove identical events, timing or effective policy.</summary>
    [Fact]
    public void EqualCopiedCountsNeverEstablishSameEventsOrEnforcement()
    {
        var a = Encode(Event(3076, "<EventData><Data>first</Data></EventData>"));
        var b = Encode(Event(3076, "<EventData><Data>second</Data></EventData>"));
        CodeIntegrityCopiedEventDeltaPreview result = ReadOnlyCodeIntegrityEventDelta.Compare(a, b);
        CodeIntegrityCopiedEventDeltaRow row = Assert.Single(result.Rows);
        Assert.Equal("SameCopiedCount", row.Disposition);
        Assert.False(result.ComparableTimeWindowsKnown);
        Assert.False(result.SourceIndependentlyVerified);
    }

    /// <summary>A malformed, foreign or DTD-bearing copied XML input fails closed on either side.</summary>
    /// <param name="malformed">Invalid copied event input.</param>
    [Theory]
    [InlineData("")]
    [InlineData("<Events />")]
    [InlineData("<Event")]
    [InlineData("<!DOCTYPE Event [<!ENTITY test 'x'>]><Event>&test;</Event>")]
    [InlineData("<Unknown />")]
    public void BadCopiedEventsFailClosedOnBothSides(string malformed)
    {
        ReadOnlyMemory<byte> good = Encode(Event(3076));
        ReadOnlyMemory<byte> bad = Encode(malformed);
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventDelta.Compare(bad, good));
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventDelta.Compare(good, bad));
    }

    /// <summary>Thirty-three records per source exceed the existing copy size admission limit.</summary>
    [Fact]
    public void ExcessiveEventSourcesAreRejectedBeforeComparison()
    {
        ReadOnlyMemory<byte> valid = Encode(Event(3076));
        ReadOnlyMemory<byte> excessive = Encode("<Events>" + string.Concat(Enumerable.Repeat(Event(3076), 33)) + "</Events>");
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventDelta.Compare(valid, excessive));
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventDelta.Compare(excessive, valid));
    }

    /// <summary>Different event XML namespaces must never be treated as equivalent source formats.</summary>
    /// <param name="otherNamespace">Namespace of the second copied source.</param>
    [Theory]
    [InlineData("urn:other:event")]
    [InlineData("urn:copy:event:v2")]
    [InlineData("http://schemas.microsoft.com/win/2004/08/events/event")]
    public void CopiedSourcesWithDifferentEventNamespacesAreRejected(string otherNamespace)
    {
        ReadOnlyMemory<byte> first = Encode(Event(3076));
        ReadOnlyMemory<byte> second = Encode(Event(3077).Replace(
            "urn:copy:event",
            otherNamespace,
            StringComparison.Ordinal));
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventDelta.Compare(first, second));
        Assert.Throws<InvalidDataException>(() => ReadOnlyCodeIntegrityEventDelta.Compare(second, first));
    }

    /// <summary>Matching event namespaces remain nonauthorizing and may contain different IDs.</summary>
    [Fact]
    public void SameEventNamespaceWithDifferentIdsRemainsSourceOnly()
    {
        ReadOnlyMemory<byte> first = Encode(Event(3076));
        ReadOnlyMemory<byte> second = Encode(Event(3089));
        CodeIntegrityCopiedEventDeltaPreview result = ReadOnlyCodeIntegrityEventDelta.Compare(first, second);
        Assert.Equal(2, result.Rows.Count);
        Assert.False(result.MayApply);
        Assert.False(result.SourceIndependentlyVerified);
        Assert.False(result.EffectiveEnforcementKnown);
        Assert.False(result.ComparableTimeWindowsKnown);
    }

    private static ReadOnlyMemory<byte> Encode(string text) => Encoding.UTF8.GetBytes(text);

    private static string Event(int id, string extra = "") =>
        "<Event xmlns=\"urn:copy:event\"><System>" +
        "<Provider Name=\"Microsoft-Windows-CodeIntegrity\"/>" +
        "<EventID>" + id.ToString(System.Globalization.CultureInfo.InvariantCulture) + "</EventID>" +
        "<Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel></System>" + extra + "</Event>";
}
