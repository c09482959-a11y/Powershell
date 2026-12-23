// <copyright file="ReadOnlyHandleBoundAclAdmission.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

using Microsoft.Win32.SafeHandles;

/// <summary>
/// Windows-only, read-only ACL inspection through one opened file handle.
/// No persistent user settings writes or Windows security-policy changes are authorized.
/// </summary>
/// <remarks>
/// The handle excludes ordinary concurrent writes and deletion while it remains open.
/// Parent traversal, installed identity, namespace substitution and persistent writer recovery
/// require independent validation. This helper grants NO authority to save preferences.
/// </remarks>
public static class ReadOnlyHandleBoundAclAdmission
{
    private const uint ReadControlAndFileAttributes = 0x00020080;
    private const uint FileShareRead = 0x00000001;
    private const uint OpenExisting = 3;
    private const uint OpenReparsePoint = 0x00200000;
    private const uint OwnerAndDaclSecurityInformation = 0x00000005;
    private const int FileObject = 1;

    /// <summary>Inspects an exact, existing preference or lock file via one held native handle.</summary>
    /// <param name="candidatePath">Untrusted candidatePath input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="expectedUser">Untrusted expectedUser input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="artifactName">Untrusted artifactName input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment InspectExistingFile(
        string? candidatePath, SecurityIdentifier expectedUser, string? artifactName)
    {
        ArgumentNullException.ThrowIfNull(expectedUser);

        // Reject LocalSystem, service accounts and nonaccount principals before opening a file.
        // Native qualification under LocalSystem must fail closed, not impersonate an end user.
        if (!expectedUser.IsAccountSid())
        {
            return new(false, "Expected user SID is not an account-shaped identity.");
        }

        if (!UserPreferenceArtifactAclAdmission.IsExpectedArtifactName(artifactName))
        {
            return new(false, "Unexpected preference artifact name.");
        }

        if (string.IsNullOrWhiteSpace(candidatePath) ||
            !Path.IsPathFullyQualified(candidatePath) ||
            candidatePath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return new(false, "Fully qualified local path is mandatory.");
        }

        try
        {
            string canonical = Path.GetFullPath(candidatePath);
            if (!string.Equals(candidatePath, canonical, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Path.GetFileName(canonical), artifactName, StringComparison.OrdinalIgnoreCase) ||
                canonical.IndexOf(':', 2) >= 0)
            {
                return new(false, "Path alias, unexpected leaf or alternate data stream.");
            }

            return InspectHeldFile(canonical, expectedUser, artifactName);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            ArgumentException or NotSupportedException or System.Security.SecurityException or
            InvalidOperationException or OverflowException)
        {
            return new(false, "Existing file handle ACL preflight could not be completed.");
        }
    }

    /// <summary>Inspects a read-control-only held file handle without granting persistence or policy-write authority.</summary>
    private static AclAssessment InspectHeldFile(
        string canonical, SecurityIdentifier expectedUser, string? artifactName)
    {
        // An attribute-and-control-only open cannot read or modify file content.
        // Deny ordinary concurrent writer/deleter opens while holding this same handle.
        using SafeFileHandle file = CreateFileW(canonical, ReadControlAndFileAttributes, FileShareRead, nint.Zero, OpenExisting, OpenReparsePoint, nint.Zero);
        if (file.IsInvalid || !GetFileInformationByHandle(file, out FileInformation first))
        {
            return new(false, "Could not acquire existing nonwriting file handle.");
        }

        AclAssessment metadata = ReadOnlyOpenedFileIdentity.EvaluateMetadata(
            first.Attributes, first.NumberOfLinks);
        if (!metadata.Accepted)
        {
            return metadata;
        }

        if (!IsMatchingFinalPath(file, canonical))
        {
            return new(false, "Held file handle does not resolve to the exact requested path.");
        }

        uint error = GetSecurityInfo(file, FileObject, OwnerAndDaclSecurityInformation, out _, out _, out _, out _, out nint securityDescriptor);
        if (error != 0 || securityDescriptor == nint.Zero)
        {
            if (securityDescriptor != nint.Zero)
            {
                _ = LocalFree(securityDescriptor);
            }

            return new(false, "Could not read security descriptor through held file handle.");
        }

        return CheckHeldFileDescriptor(file, first, canonical, securityDescriptor, expectedUser, artifactName);
    }

    /// <summary>Retains held-file ACL deserialization, identity revalidation and native descriptor free within the same try/finally.</summary>
    private static AclAssessment CheckHeldFileDescriptor(
        SafeFileHandle file,
        FileInformation first,
        string canonical,
        nint securityDescriptor,
        SecurityIdentifier expectedUser,
        string? artifactName)
    {
        try
        {
            uint length = GetSecurityDescriptorLength(securityDescriptor);
            if (length < 20 || length > 65536)
            {
                return new(false, "Unexpected file security descriptor size.");
            }

            byte[] bytes = new byte[(int)length];
            Marshal.Copy(securityDescriptor, bytes, 0, bytes.Length);
            var descriptor = new RawSecurityDescriptor(bytes, 0);

            if (!GetFileInformationByHandle(file, out FileInformation second) ||
                first.VolumeSerial != second.VolumeSerial ||
                first.FileIndexHigh != second.FileIndexHigh ||
                first.FileIndexLow != second.FileIndexLow)
            {
                return new(false, "Held file identity changed while reading the ACL.");
            }

            AclAssessment finalMetadata = ReadOnlyOpenedFileIdentity.EvaluateMetadata(
                second.Attributes, second.NumberOfLinks);
            if (!finalMetadata.Accepted || !IsMatchingFinalPath(file, canonical))
            {
                return new(false, "Held file metadata or path changed during ACL inspection.");
            }

            AclAssessment acl = UserPreferenceArtifactAclAdmission.Evaluate(
                descriptor, expectedUser, artifactName);
            if (!acl.Accepted)
            {
                return acl;
            }

            return new(true, "ACL validated through one held nonwriting handle; storage authorization remains disabled.");
        }
        finally
        {
            _ = LocalFree(securityDescriptor);
        }
    }

    private static bool IsMatchingFinalPath(SafeFileHandle file, string expected)
    {
        char[] buffer = new char[32768];
        uint written = GetFinalPathNameByHandleW(file, buffer, (uint)buffer.Length, 0);
        if (written == 0 || written >= buffer.Length)
        {
            return false;
        }

        string native = new string(buffer, 0, (int)written);
        if (!native.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return false;
        }

        string path = native[4..];
        return !path.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase) &&
            Path.IsPathFullyQualified(path) &&
            string.Equals(Path.GetFullPath(path), expected, StringComparison.OrdinalIgnoreCase);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flagsAndAttributes, nint templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle handle, out FileInformation information);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle handle, [Out, MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U2)] char[] path, uint length, uint flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInformation, out nint owner, out nint group, out nint dacl, out nint sacl, out nint securityDescriptor);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetSecurityDescriptorLength(nint descriptor);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint LocalFree(nint address);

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
