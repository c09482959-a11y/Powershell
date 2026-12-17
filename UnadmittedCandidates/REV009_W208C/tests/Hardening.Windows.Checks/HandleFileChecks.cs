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
    /// <summary>Executes the checks for isolated file identity, link count and bounded read evidence.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        int count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        void Reject(Action action, string label)
        {
            try
            {
                action();
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or Win32Exception)
            {
                Check(ok: true, label);
                return;
            }

            throw new InvalidOperationException("Accepted " + label);
        }

        var dir = Directory.CreateTempSubdirectory("HardeningHandleFixture-").FullName;
        try
        {
            var path = Path.Combine(dir, "one.bin"); var second = Path.Combine(dir, "two.bin"); var alias = Path.Combine(dir, "alias.bin");
            File.WriteAllBytes(path, new byte[] { 1, 2, 3 }); File.WriteAllBytes(second, new byte[] { 4 });
            var first = HandleFileInspection.Inspect(path); var again = HandleFileInspection.Inspect(path);
            Check(first.Volume == again.Volume && first.FileIndex == again.FileIndex, "stable handle identity");
            Check(first.Links == 1 && first.Length == 3, "handle link count and length");
            var other = HandleFileInspection.Inspect(second);
            Check(first.Volume != other.Volume || first.FileIndex != other.FileIndex, "different file identity");
            Check(first.Acl == ProtectedAclInspection.InspectExisting(path, directory: false), "handle ACL agrees with separate path query");
            Reject(() => HandleFileInspection.Inspect(Path.Combine(dir, "missing")), "missing file rejected");
            Reject(() => HandleFileInspection.Inspect(dir), "directory rejected");
            Reject(() => HandleFileInspection.Inspect(path + ":alternate"), "alternate stream rejected");
            if (!CreateHardLinkW(alias, path, nint.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            Reject(() => HandleFileInspection.Inspect(path), "multiply linked original rejected");
            Reject(() => HandleFileInspection.Inspect(alias), "multiply linked alias rejected");
            Reject(() => HandleFileInspection.ReadBounded(alias, 32, requireProtectedAcl: false), "content read rejects hardlink");
            File.Delete(alias);
            Check(HandleFileInspection.Inspect(path).Links == 1, "single link restored in fixture");
            var read = HandleFileInspection.ReadBounded(path, 3, requireProtectedAcl: false);
            Check(Enumerable.SequenceEqual(read.Content, new byte[] { 1, 2, 3 }) && read.Evidence.FileIndex == first.FileIndex, "same-handle evidence and content");
            Reject(() => HandleFileInspection.ReadBounded(path, 2, requireProtectedAcl: false), "bounded content read");
            if (!read.Evidence.Acl.Accepted)
            {
                Reject(() => HandleFileInspection.ReadBounded(path, 3, requireProtectedAcl: true), "protected read rejects untrusted fixture ACL");
            }
            else
            {
                Check(HandleFileInspection.ReadBounded(path, 3, requireProtectedAcl: true).Content.SequenceEqual(read.Content), "protected read matches accepted ACL");
            }
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }

        return count;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName, string existingName, nint reserved);
}