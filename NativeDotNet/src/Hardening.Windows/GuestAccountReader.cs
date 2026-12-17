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
    /// <summary>Evaluates account observations to identify the local guest account and its reported state.</summary>
    /// <param name="rows">The account observations.</param>
    /// <param name="machine">The local machine name.</param>
    /// <returns>The account state observation or an unknown result when identity is ambiguous.</returns>
    public static PolicyObservation Evaluate(IEnumerable<AccountObservation> rows, string machine)
    {
        ArgumentNullException.ThrowIfNull(rows);
        if (string.IsNullOrWhiteSpace(machine))
        {
            return new("Unknown - invalid machine identity", Known: false);
        }

        var guests = new List<AccountObservation>();
        foreach (var row in rows)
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

        return guests.Count == 1 ? new(guests[0].Disabled ? "0" : "1", Known: true) : new("Unknown - guest SID absent or ambiguous", Known: false);
    }

    /// <summary>Queries local account observations without changing account state.</summary>
    /// <returns>The local guest account state observation.</returns>
    public static PolicyObservation Read()
    {
        try
        {
            using var query = new ManagementObjectSearcher(new ManagementScope(@"root\cimv2"),
                new ObjectQuery("SELECT SID,Domain,LocalAccount,Disabled FROM Win32_UserAccount WHERE LocalAccount = TRUE"),
                new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(10), ReturnImmediately = true });
            using var results = query.Get();
            var rows = new List<AccountObservation>();
            foreach (ManagementObject row in results)
            {
                using (row)
                {
                    if (row["SID"] is not string sid || row["Domain"] is not string domain || row["LocalAccount"] is not bool local || row["Disabled"] is not bool disabled)
                    {
                        return new("Unknown - invalid account query response", Known: false);
                    }

                    rows.Add(new(sid, domain, local, disabled));
                    if (rows.Count > 4096)
                    {
                        return new("Unknown - account query limit", Known: false);
                    }
                }
            }

            return Evaluate(rows, Environment.MachineName);
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or COMException or System.Security.SecurityException)
        {
            return new("Unknown - local account query unavailable", Known: false);
        }
    }
}
