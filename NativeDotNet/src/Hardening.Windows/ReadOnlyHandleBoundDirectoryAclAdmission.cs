// <copyright file="ReadOnlyHandleBoundDirectoryAclAdmission.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

using Microsoft.Win32.SafeHandles;

/// <summary>
/// Read-only directory-owner and ACL preflight through one held native Windows directory handle.
/// Never creates an object, takes ownership, changes an ACL or enables preference persistence.
/// </summary>
/// <remarks>
/// An accepted observation does not hold the handle across future writes, prove independently
/// protected parent-chain identity, prevent inter-observation namespace races, or qualify
/// migration and interruption rollback. Persistent Settings Save remains disabled.
/// </remarks>
public static class ReadOnlyHandleBoundDirectoryAclAdmission
{
    private const uint ReadControlAndAttributes = 0x00020080;
    private const uint ShareRead = 0x00000001;
    private const uint OpenExisting = 3;
    private const uint OpenReparse = 0x00200000;
    private const uint BackupSemantics = 0x02000000;
    private const uint DirectoryAttribute = 0x00000010;
    private const uint ReparseAttribute = 0x00000400;
    private const uint OwnerAndDacl = 0x00000005;
    private const int FileObject = 1;

    /// <summary>Rejects malformed directory object metadata without opening or writing any file.</summary>
    /// <param name="attributes">Untrusted attributes input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment EvaluateMetadata(uint attributes)
    {
        if ((attributes & DirectoryAttribute) == 0)
        {
            return new(false, "Expected a real directory object.");
        }

        if ((attributes & ReparseAttribute) != 0)
        {
            return new(false, "Reparse-point directory objects are rejected.");
        }

        return new(true, "Directory metadata is eligible for further read-only handle ACL inspection.");
    }

    /// <summary>Inspects one existing exact local directory via a held nonwriting directory handle.</summary>
    /// <param name="requestedPath">Untrusted requestedPath input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="expectedUser">Untrusted expectedUser input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment InspectExistingDirectory(string? requestedPath, SecurityIdentifier expectedUser)
    {
        ArgumentNullException.ThrowIfNull(expectedUser);
        if (!expectedUser.IsAccountSid())
        {
            return new(false, "Authenticated current-user account identity is required.");
        }

        if (string.IsNullOrWhiteSpace(requestedPath) ||
            !Path.IsPathFullyQualified(requestedPath) ||
            requestedPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return new(false, "Exact fully qualified local directory path is required.");
        }

        try
        {
            string canonical = Path.GetFullPath(requestedPath);
            if (!string.Equals(requestedPath, canonical, StringComparison.OrdinalIgnoreCase) ||
                canonical.IndexOf(':', 2) >= 0 ||
                string.Equals(Path.TrimEndingDirectorySeparator(canonical), Path.TrimEndingDirectorySeparator(Path.GetPathRoot(canonical)!), StringComparison.OrdinalIgnoreCase))
            {
                return new(false, "Directory aliases, streams and volume-root requests are rejected.");
            }

            return InspectHeldDirectory(canonical, expectedUser);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or ArgumentException or NotSupportedException or
            PathTooLongException or InvalidOperationException or OverflowException)
        {
            return new(false, "Read-only directory-handle identity and ACL review could not be completed.");
        }
    }

    /// <summary>Uses the existing read-control-only directory handle through the unchanged security-descriptor admission.</summary>
    private static AclAssessment InspectHeldDirectory(string canonical, SecurityIdentifier expectedUser)
    {
        // An attribute-and-control-only open cannot write data or change descriptors.
        // ShareRead also denies ordinary concurrent writer and delete handles while held.
        using SafeFileHandle handle = CreateFileW(canonical, ReadControlAndAttributes, ShareRead, nint.Zero, OpenExisting, OpenReparse | BackupSemantics, nint.Zero);
        if (handle.IsInvalid || !GetFileInformationByHandle(handle, out FileInformation before))
        {
            return new(false, "Cannot hold the existing nonwriting directory object.");
        }

        AclAssessment metadata = EvaluateMetadata(before.Attributes);
        if (!metadata.Accepted || !FinalPathMatches(handle, canonical))
        {
            return new(false, "Directory object metadata or held final path is unqualified.");
        }

        uint error = GetSecurityInfo(handle, FileObject, OwnerAndDacl, out _, out _, out _, out _, out nint descriptor);
        if (error != 0 || descriptor == nint.Zero)
        {
            if (descriptor != nint.Zero)
            {
                _ = LocalFree(descriptor);
            }

            return new(false, "Held directory handle security descriptor is unavailable.");
        }

        return CheckHeldDirectoryDescriptor(handle, before, canonical, descriptor, expectedUser);
    }

    /// <summary>Retains held-directory descriptor lifetime, native identity checks and mandatory free without writes.</summary>
    private static AclAssessment CheckHeldDirectoryDescriptor(
        SafeFileHandle handle, FileInformation before, string canonical, nint descriptor, SecurityIdentifier expectedUser)
    {
        try
        {
            uint length = GetSecurityDescriptorLength(descriptor);
            if (length is < 20 or > 65536)
            {
                return new(false, "Held directory security descriptor length is invalid.");
            }

            byte[] bytes = new byte[(int)length];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            var acl = new RawSecurityDescriptor(bytes, 0);

            if (!GetFileInformationByHandle(handle, out FileInformation after) ||
                before.VolumeSerial != after.VolumeSerial ||
                before.FileIndexHigh != after.FileIndexHigh ||
                before.FileIndexLow != after.FileIndexLow ||
                !EvaluateMetadata(after.Attributes).Accepted ||
                !FinalPathMatches(handle, canonical))
            {
                return new(false, "Held directory identity, path, or metadata changed during ACL review.");
            }

            AclAssessment verdict = UserPreferenceDirectoryAclAdmission.Evaluate(acl, expectedUser);
            if (!verdict.Accepted)
            {
                return verdict;
            }

            return new(true, "Directory ACL and identity verified through one held nonwriting handle; " + "ancestor and future writer custody remain unqualified.");
        }
        finally
        {
            _ = LocalFree(descriptor);
        }
    }

    private static bool FinalPathMatches(SafeFileHandle handle, string expected)
    {
        char[] buffer = new char[32768];
        uint count = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, 0);
        if (count == 0 || count >= buffer.Length)
        {
            return false;
        }

        string resolved = new string(buffer, 0, (int)count);
        if (!resolved.StartsWith(@"\\?\", StringComparison.Ordinal) ||
            resolved.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string normalized = resolved[4..];
        return Path.IsPathFullyQualified(normalized) &&
            string.Equals(Path.GetFullPath(normalized), expected, StringComparison.OrdinalIgnoreCase);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flagsAndAttributes, nint templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle file, out FileInformation information);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle file, [Out, MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U2)] char[] path, uint capacity, uint flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetSecurityInfo(SafeFileHandle file, int objectType, uint securityInformation, out nint owner, out nint group, out nint dacl, out nint sacl, out nint descriptor);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetSecurityDescriptorLength(nint descriptor);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint LocalFree(nint descriptor);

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
