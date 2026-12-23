// <copyright file="BoundedReadOnlyObservationSequence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Captures bounded untrusted read-only evidence without propagating recoverable provider faults.</summary>
internal static class BoundedReadOnlyObservationSequence
{
    /// <summary>Copies at most the permitted population; never returns partial evidence on failure.</summary>
    /// <param name="source">Caller-supplied, potentially lazy read-only values.</param>
    /// <param name="maximum">Hard admission limit, without granting policy authority.</param>
    /// <param name="items">A stable snapshot or an empty array on failure.</param>
    /// <typeparam name="T">One native evidence observation type.</typeparam>
    /// <returns>Whether exactly one bounded read completed without a recoverable fault.</returns>
    internal static bool TryCapture<T>(IEnumerable<T> source, int maximum, out T[] items)
    {
        items = [];
        if (maximum < 0 || maximum == int.MaxValue)
        {
            return false;
        }

        try
        {
            T[] snapshot = source.Take(maximum + 1).ToArray();
            if (snapshot.Length > maximum)
            {
                return false;
            }

            items = snapshot;
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or ArgumentException or InvalidOperationException or NotSupportedException)
        {
            return false;
        }
    }
}
