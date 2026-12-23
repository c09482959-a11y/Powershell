// <copyright file="ReadOnlyOpenedFileIdentity.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Runtime.InteropServices;

using Microsoft.Win32.SafeHandles;

/// <summary>
/// Read-only, handle-backed file identity preflight using native Win32 calls.
/// It must NOT be treated as a complete race-proof preferences writer; the handle closes
/// after this observation. Reopen/rename races, handle-bound ACLs and custody remain blocked.
/// </summary>
public static class ReadOnlyOpenedFileIdentity
{
    private const uint ReadAttributesAndControl = 0x00020080;
    private const uint ReadWriteDeleteShare = 0x00000007;
    private const uint OpenExisting = 3;
    private const uint OpenReparsePoint = 0x00200000;
    private const uint FileAttributeDirectory = 0x00000010;
    private const uint FileAttributeReparsePoint = 0x00000400;

    /// <summary>Checks handle metadata without accessing filesystem contents.</summary>
    /// <param name="attributes">Untrusted attributes input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="hardLinkCount">Untrusted hardLinkCount input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment EvaluateMetadata(uint attributes, uint hardLinkCount)
    {
        if ((attributes & FileAttributeDirectory) != 0)
        {
            return new(false, "Directories cannot be admitted as preference files.");
        }

        if ((attributes & FileAttributeReparsePoint) != 0)
        {
            return new(false, "Reparse-point file handles are not admitted.");
        }

        if (hardLinkCount != 1)
        {
            return new(false, "A preference file must have exactly one hard link.");
        }

        return new(true, "Read-only handle metadata passes; opened-handle ACL and write custody remain unqualified.");
    }

    /// <summary>Compares stable filesystem identities, never path names alone.</summary>
    /// <param name="first">Untrusted first input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="second">Untrusted second input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static bool SameFileObject(OpenedFileIdentity first, OpenedFileIdentity second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        return first.VolumeSerial == second.VolumeSerial && first.FileIndex == second.FileIndex;
    }

    /// <summary>
    /// Verifies that two nonwriting observations saw the same file and path.
    /// This never defeats an intervening replace-then-restore race and grants no Save authority.
    /// </summary>
    /// <param name="before">Untrusted before input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="after">Untrusted after input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment CompareObservations(OpenedFileInspection before, OpenedFileInspection after)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);
        if (!before.Accepted || !after.Accepted ||
            before.Identity is null || after.Identity is null)
        {
            return new(false, "Both opened-file observations must succeed with identities.");
        }

        if (!string.Equals(before.Identity.CanonicalPath, after.Identity.CanonicalPath, StringComparison.OrdinalIgnoreCase) ||
            !SameFileObject(before.Identity, after.Identity))
        {
            return new(false, "Opened filesystem object changed between read-only observations.");
        }

        return new(true, "Handle identity continuity observed; not storage authorization.");
    }

    /// <summary>Observes an existing local file through a nonwriting Win32 handle.</summary>
    /// <param name="requestedPath">Untrusted requestedPath input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static OpenedFileInspection InspectExistingFile(string? requestedPath)
    {
        if (string.IsNullOrWhiteSpace(requestedPath) ||
            !Path.IsPathFullyQualified(requestedPath) ||
            requestedPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return new(false, "Fully qualified, local, nondevice file path required.", null);
        }

        try
        {
            string canonical = Path.GetFullPath(requestedPath);
            if (!string.Equals(requestedPath, canonical, StringComparison.OrdinalIgnoreCase) ||
                Path.GetFileName(canonical).EndsWith('.') ||
                Path.GetFileName(canonical).EndsWith(' ') ||
                canonical.IndexOf(':', 2) >= 0)
            {
                return new(false, "Aliases and alternate file streams are not admitted.", null);
            }

            using SafeFileHandle handle = CreateFileW(canonical, ReadAttributesAndControl, ReadWriteDeleteShare, nint.Zero, OpenExisting, OpenReparsePoint, nint.Zero);
            if (handle.IsInvalid || !GetFileInformationByHandle(handle, out FileInformation metadata))
            {
                return new(false, "Existing file handle or metadata unavailable.", null);
            }

            AclAssessment attributes = EvaluateMetadata(metadata.Attributes, metadata.NumberOfLinks);
            if (!attributes.Accepted)
            {
                return new(false, attributes.Reason, null);
            }

            char[] final = new char[32768];
            uint length = GetFinalPathNameByHandleW(handle, final, (uint)final.Length, 0);
            if (length == 0 || length >= final.Length)
            {
                return new(false, "Canonical handle path unavailable.", null);
            }

            string nativePath = new string(final, 0, (int)length);
            if (!nativePath.StartsWith(@"\\?\", StringComparison.Ordinal))
            {
                return new(false, "Unqualified handle path namespace.", null);
            }

            string normalized = nativePath[4..];
            if (normalized.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase) ||
                !Path.IsPathFullyQualified(normalized) ||
                !string.Equals(Path.GetFullPath(normalized), canonical, StringComparison.OrdinalIgnoreCase))
            {
                return new(false, "Opened filesystem object does not match requested path.", null);
            }

            ulong fileIndex = ((ulong)metadata.FileIndexHigh << 32) | metadata.FileIndexLow;
            return new(true, "Observed matching local file handle; not preference write authorization.", new OpenedFileIdentity(metadata.VolumeSerial, fileIndex, canonical));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or
            ArgumentException or NotSupportedException or PathTooLongException)
        {
            return new(false, "Unable to inspect requested local file handle.", null);
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(string fileName, uint desiredAccess, uint shareMode, nint securityAttributes, uint creationDisposition, uint flagsAndAttributes, nint templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle file, out FileInformation information);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle file, [Out, MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U2)] char[] path, uint pathLength, uint flags);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint LowDateTime;
        public uint HighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes;
        public FileTime CreationTime;
        public FileTime LastAccessTime;
        public FileTime LastWriteTime;
        public uint VolumeSerial;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }
}
