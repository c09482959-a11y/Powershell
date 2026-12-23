// <copyright file="ReadOnlyCopiedCodeIntegrityPairAdmission.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Rejects the same opened source object twice in read-only copied Code Integrity XML comparisons.</summary>
public static class ReadOnlyCopiedCodeIntegrityPairAdmission
{
    /// <summary>
    /// Requires two distinct observed filesystem objects, without claiming source authenticity,
    /// trusted ancestor custody, stable chronology, event-log identity or any policy authority.
    /// </summary>
    /// <param name="first">The handle-backed evidence returned with the first bounded read.</param>
    /// <param name="second">The handle-backed evidence returned with the second bounded read.</param>
    public static void RequireDistinctOpenedFileObjects(HandleFileEvidence first, HandleFileEvidence second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        if (first.Links != 1 || second.Links != 1 ||
            first.FileIndex == 0 || second.FileIndex == 0)
        {
            throw new InvalidDataException("Copied Code Integrity source file identity is not admissible.");
        }

        if (first.Volume == second.Volume && first.FileIndex == second.FileIndex)
        {
            throw new InvalidDataException("Two selected copied Code Integrity sources resolve to the same opened file object.");
        }
    }
}
