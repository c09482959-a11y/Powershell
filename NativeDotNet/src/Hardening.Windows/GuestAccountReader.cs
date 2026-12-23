// <copyright file="GuestAccountReader.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;

/// <summary>Provides read-only observations of the local guest account state.</summary>
public static class GuestAccountReader
{
    private const int MaxAccountObservations = 4096;

    /// <summary>Evaluates account observations to identify the local guest account and its reported state.</summary>
    /// <param name="rows">The account observations.</param>
    /// <param name="machine">The local machine name.</param>
    /// <returns>The account state observation or an unknown result when identity is ambiguous.</returns>
    public static PolicyObservation Evaluate(IEnumerable<AccountObservation?> rows, string machine)
    {
        ArgumentNullException.ThrowIfNull(rows);
        if (string.IsNullOrWhiteSpace(machine))
        {
            return new("Unknown - invalid machine identity", Known: false);
        }

        // Never trust a caller-supplied WMI account iterator to terminate or dispose cleanly.
        if (!BoundedReadOnlyObservationSequence.TryCapture(rows, MaxAccountObservations, out AccountObservation?[] observations))
        {
            return new("Unknown - account observations unavailable or excessive", Known: false);
        }

        var guests = new List<AccountObservation>();
        foreach (var row in observations)
        {
            if (row is null || (row.Local && (string.IsNullOrWhiteSpace(row.Domain) || string.IsNullOrWhiteSpace(row.Sid))))
            {
                return new("Unknown - invalid local account identity", Known: false);
            }

            if (!row.Local || !string.Equals(row.Domain, machine, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                var sid = new SecurityIdentifier(row.Sid);
                var domain = sid.AccountDomainSid;
                if (domain is not null && string.Equals(sid.Value, domain.Value + "-501", StringComparison.Ordinal))
                {
                    guests.Add(row);
                }
            }
            catch (ArgumentException)
            {
                return new("Unknown - invalid local SID", Known: false);
            }
        }

        if (guests.Count != 1)
        {
            return new("Unknown - guest SID absent or ambiguous", Known: false);
        }

        return new(guests[0].Disabled ? "0" : "1", Known: true);
    }

    /// <summary>Queries the local Guest state without modifying Windows accounts or policy.</summary>
    /// <returns>The read-only observation, or unknown if the native provider is unavailable.</returns>
    public static PolicyObservation Read() => ReadFromProvider(QueryNativeAccounts, Environment.MachineName);

    /// <summary>Evaluates an isolated read-only provider through the same bounded, fail-closed native path.</summary>
    /// <param name="provider">A deferred, non-authoritative account observation producer.</param>
    /// <param name="machine">The expected host identity.</param>
    /// <returns>Unknown if provider acquisition, materialization or disposal cannot be trusted.</returns>
    internal static PolicyObservation ReadFromProvider(
        Func<IEnumerable<AccountObservation?>?> provider,
        string machine)
    {
        ArgumentNullException.ThrowIfNull(provider);
        if (string.IsNullOrWhiteSpace(machine))
        {
            return new("Unknown - invalid machine identity", Known: false);
        }

        try
        {
            IEnumerable<AccountObservation?>? observations = provider();
            if (observations is null)
            {
                return new("Unknown - local account query unavailable", Known: false);
            }

            var rows = new List<AccountObservation>();
            using IEnumerator<AccountObservation?> enumerator = observations.GetEnumerator();
            if (enumerator is null)
            {
                return new("Unknown - local account query unavailable", Known: false);
            }

            while (enumerator.MoveNext())
            {
                AccountObservation? row = enumerator.Current;
                if (row is null ||
                    string.IsNullOrWhiteSpace(row.Sid) ||
                    string.IsNullOrWhiteSpace(row.Domain))
                {
                    return new("Unknown - invalid account query response", Known: false);
                }

                if (rows.Count >= MaxAccountObservations)
                {
                    return new("Unknown - account query limit", Known: false);
                }

                rows.Add(row);
            }

            return Evaluate(rows, machine);
        }
        catch (Exception error) when (error is ManagementException or UnauthorizedAccessException or
            COMException or System.Security.SecurityException or IOException or InvalidOperationException or
            NotSupportedException or ArgumentException)
        {
            return new("Unknown - local account query unavailable", Known: false);
        }
    }

    /// <summary>Materializes and disposes native WMI accounts through an independently testable, read-only path.</summary>
    /// <param name="open">Acquires the disposable native query, collection and deferred rows.</param>
    /// <param name="property">Reads one untrusted native field without changing Windows state.</param>
    /// <param name="disposeRow">Disposes each native account record, including on early termination.</param>
    /// <returns>Deferred accounts for the existing fail-closed Guest identity gate.</returns>
    internal static IEnumerable<AccountObservation?> ReadNativeRowSet(
        Func<(IDisposable Searcher, IDisposable Collection, IEnumerable<object?> Rows)> open,
        Func<object, string, object?> property,
        Action<object> disposeRow)
    {
        ArgumentNullException.ThrowIfNull(open);
        ArgumentNullException.ThrowIfNull(property);
        ArgumentNullException.ThrowIfNull(disposeRow);
        return EnumerateNativeRowSet(open, property, disposeRow);
    }

    /// <summary>Acquires a read-only native WMI query and transfers both disposable handles safely.</summary>
    /// <param name="open">Acquires the query handle.</param>
    /// <param name="collect">Acquires a results collection from the query handle.</param>
    /// <param name="enumerate">Projects the results into lazy native rows.</param>
    /// <returns>Owned query, results collection and deferred records.</returns>
    internal static (IDisposable Searcher, IDisposable Collection, IEnumerable<object?> Rows) AcquireNativeRowSet(
        Func<IDisposable> open,
        Func<IDisposable, IDisposable> collect,
        Func<IDisposable, IEnumerable<object?>> enumerate)
    {
        ArgumentNullException.ThrowIfNull(open);
        ArgumentNullException.ThrowIfNull(collect);
        ArgumentNullException.ThrowIfNull(enumerate);

        IDisposable query = open();
        try
        {
            IDisposable collection = collect(query);
            try
            {
                return (query, collection, enumerate(collection));
            }
            catch
            {
                collection.Dispose();
                throw;
            }
        }
        catch
        {
            query.Dispose();
            throw;
        }
    }

    /// <summary>Acquires and disposes each native row lazily after validation.</summary>
    private static IEnumerable<AccountObservation?> EnumerateNativeRowSet(
        Func<(IDisposable Searcher, IDisposable Collection, IEnumerable<object?> Rows)> open,
        Func<object, string, object?> property,
        Action<object> disposeRow)
    {
        (IDisposable searcher, IDisposable collection, IEnumerable<object?> rows) = open();
        using (searcher)
        using (collection)
        {
            foreach (object? row in rows)
            {
                if (row is null)
                {
                    yield return null;
                    continue;
                }

                try
                {
                    if (property(row, "SID") is not string sid ||
                        property(row, "Domain") is not string domain ||
                        property(row, "LocalAccount") is not bool local ||
                        property(row, "Disabled") is not bool disabled)
                    {
                        yield return null;
                    }
                    else
                    {
                        yield return new AccountObservation(sid, domain, local, disabled);
                    }
                }
                finally
                {
                    disposeRow(row);
                }
            }
        }
    }

    private static IEnumerable<AccountObservation?> QueryNativeAccounts() =>
        ReadNativeRowSet(
            OpenNativeRowSet,
            static (row, key) => ((ManagementBaseObject)row)[key],
            static row => ((ManagementBaseObject)row).Dispose());

    private static (IDisposable Searcher, IDisposable Collection, IEnumerable<object?> Rows) OpenNativeRowSet() =>
        AcquireNativeRowSet(
            static () => new ManagementObjectSearcher(
                new ManagementScope(@"root\cimv2"),
                new ObjectQuery("SELECT SID,Domain,LocalAccount,Disabled FROM Win32_UserAccount WHERE LocalAccount = TRUE"),
                new EnumerationOptions { Timeout = TimeSpan.FromSeconds(10), ReturnImmediately = true }),
            static searcher => ((ManagementObjectSearcher)searcher).Get(),
            static collection => ((ManagementObjectCollection)collection).Cast<object?>());
}
