// <copyright file="HandleFileInspection.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

// Inspection of the opened leaf, not a trusted directory traversal or mutation authority.

/// <summary>Provides inspection evidence for an opened file without granting mutation authority.</summary>
public static class HandleFileInspection
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes;
        public uint CreationLow;
        public uint CreationHigh;
        public uint AccessLow;
        public uint AccessHigh;
        public uint WriteLow;
        public uint WriteHigh;
        public uint Volume;
        public uint SizeHigh;
        public uint SizeLow;
        public uint Links;
        public uint IndexHigh;
        public uint IndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation information);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint information, nint owner, nint group, nint dacl, nint sacl, out nint descriptor);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetSecurityDescriptorLength(nint descriptor);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint LocalFree(nint memory);

    /// <summary>Inspects metadata and access-control evidence for the opened file.</summary>
    /// <param name="path">The file to inspect.</param>
    /// <returns>The file inspection evidence.</returns>
    public static HandleFileEvidence Inspect(string path)
    {
        var full = Path.GetFullPath(path);
        using var pin = DirectoryReadPin.Acquire(Path.GetDirectoryName(full) ?? throw new InvalidDataException("Missing parent."));
        using var handle = OpenLeaf(full, content: false);
        return InspectHandle(handle);
    }

    // Read the same handle that supplied the metadata and ACL. No path reopen.
    // This method does not establish trusted ancestor identity or grant mutation authority.

    /// <summary>Reads bounded content and associated evidence from the same opened file.</summary>
    /// <param name="path">The file to inspect.</param>
    /// <param name="maximumBytes">The permitted content length limit.</param>
    /// <param name="requireProtectedAcl">Whether an accepted descriptor assessment is required.</param>
    /// <returns>The inspection evidence and content bytes.</returns>
    public static (HandleFileEvidence Evidence, byte[] Content) ReadBounded(string path, int maximumBytes, bool requireProtectedAcl)
    {
        if (maximumBytes is < 1 or > 16_777_216)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumBytes));
        }

        var full = Path.GetFullPath(path);
        using var pin = DirectoryReadPin.Acquire(Path.GetDirectoryName(full) ?? throw new InvalidDataException("Missing parent."));
        using var handle = OpenLeaf(full, content: true);
        var evidence = InspectHandle(handle);
        if (requireProtectedAcl && !evidence.Acl.Accepted)
        {
            throw new InvalidDataException("Unqualified file ACL.");
        }

        if (evidence.Length > (ulong)maximumBytes)
        {
            throw new InvalidDataException("File exceeds inspection limit.");
        }

        var bytes = new byte[(int)evidence.Length];
        using var stream = new FileStream(handle, FileAccess.Read);
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1)
        {
            throw new InvalidDataException("File length changed.");
        }

        if (InspectHandle(handle) != evidence)
        {
            throw new InvalidDataException("File evidence changed during read.");
        }

        return (evidence, bytes);
    }

    private static SafeFileHandle OpenLeaf(string path, bool content)
    {
        var full = Path.GetFullPath(path);

        // Reject UNC/device paths and alternate streams. Ancestors are checked but not pinned.
        if (full.Length < 4 || !char.IsAsciiLetter(full[0]) || full[1] != ':' || full[2] != '\\' || full.AsSpan(2).Contains(':'))
        {
            throw new InvalidDataException("Expected an ordinary local file path.");
        }

        for (var parent = Directory.GetParent(full); parent is not null; parent = parent.Parent)
        {
            if (parent.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new InvalidDataException("Reparse ancestor.");
            }
        }

        // READ_CONTROL + FILE_READ_ATTRIBUTES, FILE_SHARE_READ, OPEN_EXISTING, OPEN_REPARSE_POINT.
        var handle = CreateFileW(full, content ? 0x80020080u : 0x00020080u, 1, nint.Zero, 3, 0x00200000, nint.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error);
        }

        return handle;
    }

    private static HandleFileEvidence InspectHandle(SafeFileHandle handle)
    {
        if (!GetFileInformationByHandle(handle, out var info))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        if ((info.Attributes & 0x410) != 0 || info.Links != 1)
        {
            throw new InvalidDataException("Directory, reparse point or multiply linked file.");
        }

        nint descriptor = nint.Zero;
        try
        {
            uint status = GetSecurityInfo(handle, 1, 5, nint.Zero, nint.Zero, nint.Zero, nint.Zero, out descriptor);
            if (status != 0)
            {
                throw new Win32Exception(unchecked((int)status));
            }

            if (descriptor == nint.Zero)
            {
                throw new InvalidDataException("Missing security descriptor.");
            }

            uint length = GetSecurityDescriptorLength(descriptor);
            if (length < 20 || length > 65536)
            {
                throw new InvalidDataException("Invalid descriptor length.");
            }

            var bytes = new byte[(int)length];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            var acl = ProtectedAclInspection.Evaluate(new RawSecurityDescriptor(bytes, 0));
            return new(info.Volume, ((ulong)info.IndexHigh << 32) | info.IndexLow, info.Links, ((ulong)info.SizeHigh << 32) | info.SizeLow, acl);
        }
        finally
        {
            if (descriptor != nint.Zero)
            {
                _ = LocalFree(descriptor);
            }
        }
    }
}
