// <copyright file="ReadinessProbeChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using Hardening.Windows;

/// <summary>Contains checks for readiness observation population and labels.</summary>
internal static class ReadinessProbeChecks
{
    /// <summary>Executes the checks for readiness observation population and labels.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        var results = ReadinessProbes.Read();
        string[] labels = { "Windows edition/build: ", "Domain and virtualization: ", "Defender health: ", "TPM initial state: ", "Virtualization-based security: ", "Defender controlled folder access: ", "SMB1 client: ", "NetBIOS: ", "WPAD: " };
        if (results.Count != labels.Length)
        {
            throw new InvalidOperationException("Readiness population.");
        }

        for (int i = 0; i < labels.Length; i++)
        {
            if (!results[i].StartsWith(labels[i], StringComparison.Ordinal) || results[i].Length <= labels[i].Length)
            {
                throw new InvalidOperationException("Missing readiness result.");
            }

            Console.WriteLine("PASS readiness report slot " + labels[i]);
            Console.WriteLine("READ-ONLY " + results[i]);
        }

        return labels.Length;
    }
}