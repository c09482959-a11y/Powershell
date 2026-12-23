// <copyright file="ReadOnlyHeldLegacyFileIdentity.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Runtime.InteropServices;

using Microsoft.Win32.SafeHandles;

/// <summary>
/// Read-only source-file identity checks performed on the already-open migration stream.
/// Never creates, writes, renames or deletes a file; does not grant production storage custody.
/// </summary>
/// <remarks>
/// FileShare.Read on the caller's stream excludes ordinary writers and deletion until disposal,
/// but parent-chain namespace control, protected owner/DACL, adversarial native handle access,
/// cross-account behavior and crash recovery remain separate unqualified release gates.
/// </remarks>
public static class ReadOnlyHeldLegacyFileIdentity
{
    private const uint DirectoryAttribute = 0x00000010;
    private const uint ReparseAttribute = 0x00000400;

    /// <summary>Returns the identity and exact final path of a previously opened file handle.</summary>
    /// <param name="openedStream">Untrusted openedStream input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="expectedLocalPath">Untrusted expectedLocalPath input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static OpenedFileInspection InspectOpenedFile(
        FileStream? openedStream, string? expectedLocalPath)
    {
        if (openedStream is null || !openedStream.CanRead ||
            string.IsNullOrWhiteSpace(expectedLocalPath) ||
            !Path.IsPathFullyQualified(expectedLocalPath) ||
            expectedLocalPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return new(false, "Existing readable stream and exact local path required.", null);
        }

        try
        {
            string canonical = Path.GetFullPath(expectedLocalPath);
            if (!string.Equals(expectedLocalPath, canonical, StringComparison.OrdinalIgnoreCase) ||
                canonical.IndexOf(':', 2) >= 0 ||
                Path.GetFileName(canonical).EndsWith('.') ||
                Path.GetFileName(canonical).EndsWith(' '))
            {
                return new(false, "Legacy source aliases, streams and device paths are rejected.", null);
            }

            return ValidateHeldStreamIdentity(openedStream, canonical);
        }
        catch (Exception error) when (error is IOException or ObjectDisposedException or
            UnauthorizedAccessException or ArgumentException or NotSupportedException or
            PathTooLongException or InvalidOperationException)
        {
            return new(false, "Unable to verify held legacy source object identity.", null);
        }
    }

    /// <summary>Fail closed if the same held source was not observed throughout migration.</summary>
    /// <param name="openedStream">Untrusted openedStream input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="localPath">Untrusted localPath input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="earlier">Untrusted earlier input for the bounded, read-only admission or source-inspection operation.</param>
    public static void RequireContinuousIdentity(
        FileStream openedStream, string localPath, OpenedFileInspection earlier)
    {
        OpenedFileInspection later = InspectOpenedFile(openedStream, localPath);
        if (!ReadOnlyOpenedFileIdentity.CompareObservations(earlier, later).Accepted)
        {
            throw new InvalidDataException("Held legacy source identity or path continuity could not be verified.");
        }
    }

    /// <summary>Validates one already opened legacy-source stream using unchanged held Win32 identity checks.</summary>
    /// <param name="openedStream">The previously validated readable file stream.</param>
    /// <param name="canonical">The previously validated exact full local path.</param>
    /// <returns>Non-authorizing held-handle evidence or an explicit refusal.</returns>
    private static OpenedFileInspection ValidateHeldStreamIdentity(FileStream openedStream, string canonical)
    {
        SafeFileHandle handle = openedStream.SafeFileHandle;
        if (handle.IsInvalid || handle.IsClosed ||
            !GetFileInformationByHandle(handle, out FileInformation before))
        {
            return new(false, "Held source file metadata is unavailable.", null);
        }

        if ((before.Attributes & (DirectoryAttribute | ReparseAttribute)) != 0 ||
            !ReadOnlyOpenedFileIdentity.EvaluateMetadata(
                before.Attributes, before.NumberOfLinks).Accepted)
        {
            return new(false, "Held source file reparse, directory or hard-link metadata rejected.", null);
        }

        char[] final = new char[32768];
        uint length = GetFinalPathNameByHandleW(handle, final, (uint)final.Length, 0);
        if (length is 0 or >= 32768)
        {
            return new(false, "Held source final path unavailable.", null);
        }

        string native = new string(final, 0, (int)length);
        if (!native.StartsWith(@"\\?\", StringComparison.Ordinal) ||
            native.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return new(false, "Held source path namespace unqualified.", null);
        }

        string normalized = native[4..];
        if (!Path.IsPathFullyQualified(normalized) ||
            !string.Equals(Path.GetFullPath(normalized), canonical, StringComparison.OrdinalIgnoreCase) ||
            !GetFileInformationByHandle(handle, out FileInformation after) ||
            before.VolumeSerial != after.VolumeSerial ||
            before.FileIndexHigh != after.FileIndexHigh ||
            before.FileIndexLow != after.FileIndexLow ||
            !ReadOnlyOpenedFileIdentity.EvaluateMetadata(after.Attributes, after.NumberOfLinks).Accepted)
        {
            return new(false, "Held source identity, final path or metadata changed.", null);
        }

        ulong index = ((ulong)after.FileIndexHigh << 32) | after.FileIndexLow;
        return new(true, "Same held ordinary legacy file identity and exact local final path observed.", new OpenedFileIdentity(after.VolumeSerial, index, canonical));
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle file, out FileInformation information);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle file, [Out, MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U2)] char[] path, uint capacity, uint flags);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint Low;
        public uint High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes;
        public FileTime Created;
        public FileTime LastAccessed;
        public FileTime LastWritten;
        public uint VolumeSerial;
        public uint SizeHigh;
        public uint SizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }
}
