// <copyright file="SecurityExportCatalogSnapshotContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using System.Text;
using Xunit;

/// <summary>The read-only security export must admit one stable, exact catalog snapshot.</summary>
public sealed class SecurityExportCatalogSnapshotContracts
{
    private static readonly CatalogEntry[] Original = Catalog.LoadEmbedded().ToArray();

    private enum Mode
    {
        Exact,
        OneExtra,
        OneMissing,
        Forged,
        ThrowAcquire,
        ThrowAdvance,
        ThrowDispose,
        CountDrift,
    }

    /// <summary>One bounded catalog enumeration is sufficient for the supported eleven security values.</summary>
    [Fact]
    public void ExactCatalogIsConsumedOnceWithoutUsingCallerIndexer()
    {
        var supplied = new AdversarialCatalog(Mode.Exact);
        var parsed = SecurityExportReader.Parse(EncodedExport(), supplied);
        Assert.Equal(11, parsed.Count);
        Assert.True(parsed["S003"].Known);
        Assert.Equal("1", parsed["S003"].Display);
        Assert.Equal(1, supplied.EnumerationCount);
        Assert.Equal(Original.Length, supplied.Emitted);
    }

    /// <summary>An untrusted Count of 342 cannot conceal an extra catalog record.</summary>
    [Fact]
    public void Hidden343RdControlIsRejectedBeforeExportInterpretation()
    {
        var supplied = new AdversarialCatalog(Mode.OneExtra);
        Assert.Throws<InvalidDataException>(() => SecurityExportReader.Parse(EncodedExport(), supplied));
        Assert.Equal(1, supplied.EnumerationCount);
        Assert.Equal(Original.Length + 1, supplied.Emitted);
    }

    /// <summary>Truncated enumeration cannot be reconciled with the declared canonical count.</summary>
    [Fact]
    public void MissingFinalControlIsRejected()
    {
        var supplied = new AdversarialCatalog(Mode.OneMissing);
        Assert.Throws<InvalidDataException>(() => SecurityExportReader.Parse(EncodedExport(), supplied));
        Assert.Equal(1, supplied.EnumerationCount);
    }

    /// <summary>Identity checks include the original value and metadata, not just the ID.</summary>
    [Fact]
    public void ForgedCatalogValueIsRejectedBeforeParsing()
    {
        var supplied = new AdversarialCatalog(Mode.Forged);
        Assert.Throws<InvalidDataException>(() => SecurityExportReader.Parse(EncodedExport(), supplied));
        Assert.Equal(1, supplied.EnumerationCount);
    }

    /// <summary>Provider enumeration failures must be normalized to explicit invalid evidence.</summary>
    /// <param name="failure">Synthetic collection fault.</param>
    [Theory]
    [InlineData("ThrowAcquire")]
    [InlineData("ThrowAdvance")]
    [InlineData("ThrowDispose")]
    public void IteratorFaultRejectsCatalogInsteadOfEscapingProviderException(string failure)
    {
        var supplied = new AdversarialCatalog(Enum.Parse<Mode>(failure, ignoreCase: false));
        var error = Assert.Throws<InvalidDataException>(
            () => SecurityExportReader.Parse(EncodedExport(), supplied));
        Assert.NotNull(error.InnerException);
        Assert.Equal(1, supplied.EnumerationCount);
    }

    /// <summary>Catalog population changes between Count checks must fail admission.</summary>
    [Fact]
    public void ChangingReportedCatalogCountIsRejected()
    {
        var supplied = new AdversarialCatalog(Mode.CountDrift);
        Assert.Throws<InvalidDataException>(() => SecurityExportReader.Parse(EncodedExport(), supplied));
        Assert.Equal(1, supplied.EnumerationCount);
    }

    /// <summary>The native export path must reject a malformed catalog before invoking secedit.</summary>
    [Fact]
    public void ReadRejectsOverlongCatalogBeforeNativeExport()
    {
        var supplied = new AdversarialCatalog(Mode.OneExtra);
        Assert.Throws<InvalidDataException>(() => SecurityExportReader.Read(supplied));
        Assert.Equal(1, supplied.EnumerationCount);
    }

    private static byte[] EncodedExport() =>
        [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes("[System Access]\r\nPasswordComplexity = 1\r\n")];

    /// <summary>Provider-supplied observation collection, including an intentionally untrusted indexer.</summary>
    private sealed class AdversarialCatalog : IReadOnlyList<CatalogEntry>
    {
        private readonly Mode mode;
        private int countReads;

        internal AdversarialCatalog(Mode mode) => this.mode = mode;

        public int Count
        {
            get
            {
                this.countReads++;
                return this.mode == Mode.CountDrift && this.countReads > 1
                    ? Original.Length - 1
                    : Original.Length;
            }
        }

        internal int EnumerationCount { get; private set; }

        internal int Emitted { get; private set; }

        public CatalogEntry this[int index] => throw new InvalidOperationException("Caller indexer is not trusted.");

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            this.EnumerationCount++;
            if (this.EnumerationCount > 1 || this.mode == Mode.ThrowAcquire)
            {
                throw new InvalidOperationException("The untrusted collection changed during its second enumeration.");
            }

            IEnumerable<CatalogEntry> source = this.Enumerate();
            return this.mode == Mode.ThrowDispose
                ? new FaultingDisposalSequence<CatalogEntry>(source).GetEnumerator()
                : source.GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();

        private IEnumerable<CatalogEntry> Enumerate()
        {
            int end = Original.Length - (this.mode == Mode.OneMissing ? 1 : 0);
            for (int i = 0; i < end; i++)
            {
                this.Emitted++;
                yield return i == 0 && this.mode == Mode.Forged
                    ? Original[i] with { Value = "DWORD:999999" }
                    : Original[i];
                if (this.mode == Mode.ThrowAdvance)
                {
                    throw new InvalidOperationException("Synthetic MoveNext failure.");
                }
            }

            if (this.mode == Mode.OneExtra)
            {
                this.Emitted++;
                yield return Original[0];
            }
        }
    }
}
