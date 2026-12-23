// <copyright file="IsolatedPreferenceOrphanInventory.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security;

/// <summary>
/// Strictly read-only inventory of bounded pending DPAPI envelopes under the
/// already admitted disposable test fixture; never reads, deletes, trusts or
/// promotes an orphaned envelope. No production profile or policy authority.
/// </summary>
/// <remarks>
/// A path-based inventory cannot prove stable handle identities, trusted
/// generation custody, power-loss durability or concurrent namespace integrity.
/// Those remain mandatory independent requirements for production recovery.
/// </remarks>
public static class IsolatedPreferenceOrphanInventory
{
    private const int MaximumDirectoryEntries = 64;
    private const int MaximumPendingFiles = 16;
    private const int MaximumEnvelopeBytes = 25000;
    private const string CommittedName = "isolated-preferences.envelope";
    private const string LockName = ".isolated-preferences.lock";

    /// <summary>
    /// Inspects names, metadata and object types only. Rejects unrecognized,
    /// oversized, zero-length or reparse entries without creating any files.
    /// </summary>
    /// <param name="existingTestDirectory">An existing admitted GUID scratch child.</param>
    /// <returns>Non-authorizing orphan classification, fail-closed on defects.</returns>
    public static IsolatedPreferenceOrphanInventoryReport Inspect(string existingTestDirectory)
    {
        _ = new IsolatedProtectedPreferenceDraftStore(existingTestDirectory);
        try
        {
            return InspectEntries(existingTestDirectory);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            return Fail("Read-only isolated preference inventory unavailable.");
        }
    }

    /// <summary>Classifies only pre-qualified isolated scratch entries; neither reads secrets nor enables persistence.</summary>
    private static IsolatedPreferenceOrphanInventoryReport InspectEntries(string existingTestDirectory)
    {
        int count = 0;
        int pending = 0;
        bool committed = false;

        foreach (string path in Directory.EnumerateFileSystemEntries(existingTestDirectory))
        {
            if (++count > MaximumDirectoryEntries)
            {
                return Fail("Isolated preference directory contains too many entries.");
            }

            FileAttributes attributes = File.GetAttributes(path);
            if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != default(FileAttributes))
            {
                return Fail("Isolated preferences include an unqualified object type.");
            }

            string name = Path.GetFileName(path);
            var info = new FileInfo(path);
            if (string.Equals(name, CommittedName, StringComparison.Ordinal))
            {
                if (info.Length is < 57 or > MaximumEnvelopeBytes)
                {
                    return Fail("Committed isolated preference envelope has an invalid size.");
                }

                committed = true;
                continue;
            }

            if (string.Equals(name, LockName, StringComparison.Ordinal))
            {
                if (info.Length != 0)
                {
                    return Fail("Isolated preference lock file contains unexpected data.");
                }

                continue;
            }

            if (!CanonicalPendingName(name) || info.Length is < 57 or > MaximumEnvelopeBytes)
            {
                return Fail("Unrecognized or invalid isolated preference transaction artifact.");
            }

            if (++pending > MaximumPendingFiles)
            {
                return Fail("Too many orphaned isolated preference transactions.");
            }
        }

        if (pending != 0)
        {
            return new(true, committed, pending, true, false, "Uncommitted encrypted preference data detected; requires independently authenticated manual recovery.");
        }

        return new(true, committed, 0, false, false, "No incomplete transaction artifacts detected; no persistent Settings Save is authorized.");
    }

    private static bool CanonicalPendingName(string? name)
    {
        if (name is not { Length: 41 } || name[0] != '.' ||
            !name.EndsWith(".pending", StringComparison.Ordinal) ||
            !Guid.TryParseExact(name.Substring(1, 32), "N", out Guid id))
        {
            return false;
        }

        return string.Equals(name, "." + id.ToString("N") + ".pending", StringComparison.Ordinal);
    }

    private static IsolatedPreferenceOrphanInventoryReport Fail(string description) =>
        new(false, false, 0, true, false, description + " No recovery or Save is authorized.");
}
