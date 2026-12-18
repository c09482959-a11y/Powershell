// <copyright file="ReadinessReport.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security.Principal;

/// <summary>Builds a read-only engineering readiness report, not a compliance certification.</summary>
public static class ReadinessReport
{
    /// <summary>Combines current runtime information, qualification limitations and readiness observations.</summary>
    /// <returns>The read-only collection of report lines.</returns>
    public static IReadOnlyList<string> Build()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var admin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        string[] headings =
        [
            "Read-only engineering readiness; not compliance certification.",
            $"Windows version: {Environment.OSVersion.Version}; 64-bit process: {Environment.Is64BitProcess}",
            $"Administrator token: {admin}; token is not deployment authorization.",
            "Protected installation, trusted keys, generation storage and recovery migration: NOT QUALIFIED.",
            "Native Apply Hardening and Reset to Windows Defaults: BLOCKED.",
            "Secure Boot, TPM readiness, VBS service details, ASR, BitLocker, firewall, application control, recovery accounts, servicing and WinRE: further independent readiness probes pending.",
            "Manual recovery and mitigation checks remain required. No secrets collected.",
        ];
        return Array.AsReadOnly(headings.Concat(ReadinessProbes.Read()).ToArray());
    }
}