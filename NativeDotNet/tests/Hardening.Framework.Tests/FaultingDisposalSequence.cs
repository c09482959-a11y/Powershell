// <copyright file="FaultingDisposalSequence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;

/// <summary>
/// Deliberate fault-injection enumerable for proving consumer handling of
/// a provider's Dispose failure, without throwing from an iterator finally.
/// The callback belongs exclusively to test-owned enumerable instances.
/// </summary>
/// <typeparam name="T">Element type of the synthetic fault-injection enumeration.</typeparam>
/// <param name="source">Synthetic source enumerable used for a disposal failure.</param>
internal sealed class FaultingDisposalSequence<T>(IEnumerable<T> source) : IEnumerable<T>
{
    private static readonly Action DisposeFailure =
        () => throw new IOException("Synthetic provider enumerator disposal failure.");

    /// <summary>Gets the synthetic enumerator that faults when disposed.</summary>
    /// <returns>An enumerator with an injected disposal failure.</returns>
    public IEnumerator<T> GetEnumerator() => new FaultingEnumerator(source.GetEnumerator(), DisposeFailure);

    IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();

    private sealed class FaultingEnumerator(IEnumerator<T> sourceEnumerator, Action fault) : IEnumerator<T>
    {
        public T Current => sourceEnumerator.Current;

        object IEnumerator.Current => this.Current!;

        public bool MoveNext() => sourceEnumerator.MoveNext();

        public void Reset() => sourceEnumerator.Reset();

        public void Dispose()
        {
            sourceEnumerator.Dispose();
            fault();
        }
    }
}
