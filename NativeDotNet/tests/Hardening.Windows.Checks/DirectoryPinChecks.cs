// <copyright file="DirectoryPinChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using System.ComponentModel;
using Hardening.Windows;

/// <summary>Contains checks for isolated directory pin and bounded file read fixtures.</summary>
internal static class DirectoryPinChecks
{
    /// <summary>Executes the checks for isolated directory pin and bounded file read fixtures.</summary>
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
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or InvalidDataException)
            {
                Check(ok: true, label);
                return;
            }

            throw new InvalidOperationException("Accepted " + label);
        }

        var root = Directory.CreateTempSubdirectory("HardeningPinFixture-").FullName;
        var parent = Path.Combine(root, "parent");
        var child = Path.Combine(parent, "child");
        var moved = Path.Combine(root, "moved");
        Directory.CreateDirectory(child);
        try
        {
            var path = Path.Combine(child, "state.bin");
            File.WriteAllBytes(path, new byte[] { 1, 2 });
            using (var pin = DirectoryReadPin.Acquire(child))
            {
                Reject(() => Directory.Move(parent, moved), "pinned ancestor rename blocked");
                Check(Enumerable.SequenceEqual(HandleFileInspection.ReadBounded(path, 2, requireProtectedAcl: false).Content, new byte[] { 1, 2 }), "pinned nested file read");
                Reject(() => DirectoryReadPin.Acquire(Path.Combine(root, "missing")), "missing directory pin rejected");
                Reject(() => DirectoryReadPin.Acquire(path), "file cannot be pinned as directory");
                GC.KeepAlive(pin);
            }

            Directory.Move(parent, moved);
            Check(File.Exists(Path.Combine(moved, "child", "state.bin")), "rename after pin release");
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }

        return count;
    }
}