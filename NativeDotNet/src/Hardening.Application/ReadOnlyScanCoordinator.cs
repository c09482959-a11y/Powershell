// <copyright file="ReadOnlyScanCoordinator.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Application;

using System.Buffers;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;

/// <summary>Schedules bounded, cancellable read-only observations with explicit unknown outcomes.</summary>
public static class ReadOnlyScanCoordinator
{
    private const int MaximumConcurrency = 8;
    private const int MaximumDisplayLength = 4096;

    /// <summary>Reads every admitted control without permitting mutation or returning an authorization token.</summary>
    /// <param name="catalog">The exact, unchanged embedded catalog in admitted order.</param>
    /// <param name="observer">A read-only observation delegate; callers must not provide a write-capable delegate.</param>
    /// <param name="concurrency">The bounded number of simultaneously active readers, from one through eight.</param>
    /// <param name="cancellationToken">Cancels pending reads and propagates cancellation without returning a partial report.</param>
    /// <returns>A complete, immutable read-only report with separate policy and live known flags.</returns>
    public static async Task<ReadOnlyScanReport> ScanAsync(
        IReadOnlyList<CatalogEntry> catalog,
        Func<CatalogEntry, CancellationToken, Task<(PolicyObservation Policy, RegistryObservation Live)>> observer,
        int concurrency,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(observer);
        if (concurrency is < 1 or > MaximumConcurrency)
        {
            throw new ArgumentOutOfRangeException(nameof(concurrency));
        }

        cancellationToken.ThrowIfCancellationRequested();
        var admitted = Catalog.LoadEmbedded();
        if (catalog.Count != admitted.Count)
        {
            throw new InvalidDataException("The read-only scan requires the exact admitted catalog and order.");
        }

        // An untrusted IReadOnlyList can report an honest Count but enumerate forever.
        // Enumerate once into a bounded immutable-size snapshot, never its indexer.
        var selection = new CatalogEntry[admitted.Count];
        int position = 0;
        foreach (CatalogEntry entry in catalog)
        {
            if (position >= selection.Length)
            {
                throw new InvalidDataException("The read-only scan exceeded the admitted catalog limit.");
            }

            selection[position++] = entry;
        }

        if (position != selection.Length || catalog.Count != selection.Length ||
            !selection.SequenceEqual(admitted))
        {
            throw new InvalidDataException("The read-only scan requires the exact admitted catalog and order.");
        }

        var observations = new ReadOnlyScanItem[selection.Length];
        var parallelOptions = new ParallelOptions
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = concurrency,
        };
        await Parallel.ForEachAsync(
            Enumerable.Range(0, selection.Length),
            parallelOptions,
            async (index, token) =>
            {
                observations[index] = await ObserveAsync(selection[index], observer, token).ConfigureAwait(false);
            }).ConfigureAwait(false);

        // A non-cooperative final reader must not turn a canceled scan into completed evidence.
        cancellationToken.ThrowIfCancellationRequested();
        return new(
            Array.AsReadOnly(observations),
            observations.Count(item => item.Policy.Known),
            observations.Count(item => item.Live.Known));
    }

    private static async Task<ReadOnlyScanItem> ObserveAsync(
        CatalogEntry entry,
        Func<CatalogEntry, CancellationToken, Task<(PolicyObservation Policy, RegistryObservation Live)>> observer,
        CancellationToken cancellationToken)
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Cancellation must end this scan even when an external read ignores its token.
            var (policy, live) = await observer(entry, cancellationToken).WaitAsync(cancellationToken).ConfigureAwait(false);
            return new(entry.Id, ValidatePolicy(policy), ValidateLive(live));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // An observation-specific timeout must not cancel the caller's whole scan.
            return Unknown(entry.Id);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or SecurityException or Win32Exception or COMException or TimeoutException or ObjectDisposedException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            // A failed read must remain unknown, never silently become a configured state.
            return Unknown(entry.Id);
        }
    }

    private static ReadOnlyScanItem Unknown(string id) =>
        new(id, new("Unknown - read-only observation unavailable", Known: false), new("Unknown - read-only observation unavailable", Known: false));

    private static PolicyObservation ValidatePolicy(PolicyObservation? observation)
    {
        if (observation is null || !ValidDisplay(observation.Display))
        {
            return new("Unknown - invalid policy observation", Known: false);
        }

        return observation;
    }

    private static RegistryObservation ValidateLive(RegistryObservation? observation)
    {
        if (observation is null || !ValidDisplay(observation.Display))
        {
            return new("Unknown - invalid live observation", Known: false);
        }

        return observation;
    }

    private static bool ValidDisplay(string? text)
    {
        if (text is null || text.Length > MaximumDisplayLength)
        {
            return false;
        }

        // Invalid UTF-16 cannot become a known policy or effective-state observation.
        ReadOnlySpan<char> remaining = text.AsSpan();
        while (!remaining.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(remaining, out var scalar, out int consumed) != OperationStatus.Done)
            {
                return false;
            }

            var category = Rune.GetUnicodeCategory(scalar);
            if ((category == UnicodeCategory.Control && scalar.Value is not (9 or 10 or 13)) ||
                category is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                return false;
            }

            remaining = remaining[consumed..];
        }

        return true;
    }
}
