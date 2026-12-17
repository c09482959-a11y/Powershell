// <copyright file="HandleFileChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using System.ComponentModel;
using System.Runtime.InteropServices;
using Hardening.Windows;

/// <summary>Contains checks for isolated file identity, link count and bounded read evidence.</summary>
internal static class HandleFileChecks
{
    /// <summary>Executes identity, hard-link rejection, and bounded-content scenarios.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        var directory = Directory.CreateTempSubdirectory("HardeningHandleFixture-").FullName;
        try
        {
            var originalPath = Path.Combine(directory, "one.bin");
            var otherPath = Path.Combine(directory, "two.bin");
            var aliasPath = Path.Combine(directory, "alias.bin");
            File.WriteAllBytes(originalPath, new byte[] { 1, 2, 3 });
            File.WriteAllBytes(otherPath, new byte[] { 4 });

            var originalEvidence = HandleFileInspection.Inspect(originalPath);
            int count = VerifyIdentityAndPathRejections(directory, originalPath, otherPath, originalEvidence);
            count += VerifyHardLinkRejection(originalPath, aliasPath);
            count += VerifyBoundedRead(originalPath, originalEvidence);
            return count;
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>Checks stable file identity, ACL agreement and unsupported paths.</summary>
    private static int VerifyIdentityAndPathRejections(
        string directory,
        string originalPath,
        string otherPath,
        HandleFileEvidence originalEvidence)
    {
        int count = 0;
        var repeatedEvidence = HandleFileInspection.Inspect(originalPath);
        count += Check(
            originalEvidence.Volume == repeatedEvidence.Volume && originalEvidence.FileIndex == repeatedEvidence.FileIndex,
            "stable handle identity");
        count += Check(originalEvidence.Links == 1 && originalEvidence.Length == 3, "handle link count and length");

        var otherEvidence = HandleFileInspection.Inspect(otherPath);
        count += Check(
            originalEvidence.Volume != otherEvidence.Volume || originalEvidence.FileIndex != otherEvidence.FileIndex,
            "different file identity");
        count += Check(
            originalEvidence.Acl == ProtectedAclInspection.InspectExisting(originalPath, directory: false),
            "handle ACL agrees with separate path query");
        count += ExpectRejection(() => HandleFileInspection.Inspect(Path.Combine(directory, "missing")), "missing file rejected");
        count += ExpectRejection(() => HandleFileInspection.Inspect(directory), "directory rejected");
        count += ExpectRejection(() => HandleFileInspection.Inspect(originalPath + ":alternate"), "alternate stream rejected");
        return count;
    }

    /// <summary>Rejects multiply linked file identities and confirms recovery after removal.</summary>
    private static int VerifyHardLinkRejection(string originalPath, string aliasPath)
    {
        if (!CreateHardLinkW(aliasPath, originalPath, nint.Zero))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        int count = 0;
        count += ExpectRejection(() => HandleFileInspection.Inspect(originalPath), "multiply linked original rejected");
        count += ExpectRejection(() => HandleFileInspection.Inspect(aliasPath), "multiply linked alias rejected");
        count += ExpectRejection(
            () => HandleFileInspection.ReadBounded(aliasPath, 32, requireProtectedAcl: false),
            "content read rejects hardlink");
        File.Delete(aliasPath);
        count += Check(HandleFileInspection.Inspect(originalPath).Links == 1, "single link restored in fixture");
        return count;
    }

    /// <summary>Checks same-handle content, read bounds and ACL qualification.</summary>
    private static int VerifyBoundedRead(string originalPath, HandleFileEvidence originalEvidence)
    {
        var read = HandleFileInspection.ReadBounded(originalPath, 3, requireProtectedAcl: false);
        int count = Check(
            read.Content.SequenceEqual(new byte[] { 1, 2, 3 }) && read.Evidence.FileIndex == originalEvidence.FileIndex,
            "same-handle evidence and content");
        count += ExpectRejection(
            () => HandleFileInspection.ReadBounded(originalPath, 2, requireProtectedAcl: false),
            "bounded content read");

        if (!read.Evidence.Acl.Accepted)
        {
            count += ExpectRejection(
                () => HandleFileInspection.ReadBounded(originalPath, 3, requireProtectedAcl: true),
                "protected read rejects untrusted fixture ACL");
        }
        else
        {
            count += Check(
                HandleFileInspection.ReadBounded(originalPath, 3, requireProtectedAcl: true).Content.SequenceEqual(read.Content),
                "protected read matches accepted ACL");
        }

        return count;
    }

    /// <summary>Records a checked invariant without changing the fixture.</summary>
    private static int Check(bool accepted, string label)
    {
        if (!accepted)
        {
            throw new InvalidOperationException(label);
        }

        Console.WriteLine("PASS " + label);
        return 1;
    }

    /// <summary>Accepts only the documented failure categories from the inspected operation.</summary>
    private static int ExpectRejection(Action action, string label)
    {
        try
        {
            action();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or Win32Exception)
        {
            return Check(accepted: true, label);
        }

        throw new InvalidOperationException("Accepted " + label);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName, string existingName, nint reserved);
}
