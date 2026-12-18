// <copyright file="DirectoryReadPin.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

// Holds ordinary directory handles without FILE_SHARE_DELETE during a bounded read.
// Does not establish trusted ACLs, volume provenance or authorization for writes.

/// <summary>Holds directory handles during inspection without establishing trusted path identity or write authority.</summary>
public sealed class DirectoryReadPin : IDisposable
{
    private readonly List<SafeFileHandle> handles = [];

    private DirectoryReadPin()
    {
    }

    /// <summary>Acquires the directory inspection handles.</summary>
    /// <param name="directory">The directory to inspect.</param>
    /// <returns>The disposable directory handle collection.</returns>
    public static DirectoryReadPin Acquire(string directory)
    {
        var full = Path.GetFullPath(directory);
        if (full.Length < 3 || !char.IsAsciiLetter(full[0]) || full[1] != ':' || full[2] != '\\' || full.AsSpan(2).Contains(':'))
        {
            throw new InvalidDataException("Ordinary local directory required.");
        }

        var chain = new Stack<string>();
        for (DirectoryInfo? current = new(full); current is not null; current = current.Parent)
        {
            chain.Push(current.FullName);
        }

        var pin = new DirectoryReadPin();
        try
        {
            uint? volume = null;
            foreach (var path in chain)
            {
                var handle = pin.OpenAndPin(path);
                if (!GetFileInformationByHandle(handle, out var info))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                if ((info.Attributes & 0x410) != 0x10)
                {
                    throw new InvalidDataException("Non-directory or reparse ancestor.");
                }

                if (volume is not null && volume != info.Volume)
                {
                    throw new InvalidDataException("Unexpected volume transition.");
                }

                volume = info.Volume;
            }

            return pin;
        }
        catch
        {
            pin.Dispose();
            throw;
        }
    }

    /// <summary>Releases the held directory handles.</summary>
    public void Dispose()
    {
        for (int i = this.handles.Count - 1; i >= 0; i--)
        {
            this.handles[i].Dispose();
        }

        this.handles.Clear();
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out Information information);

    /// <summary>Opens and owns a directory handle, disposing it if ownership cannot be transferred.</summary>
    /// <param name="path">The directory in the canonical ancestor chain.</param>
    /// <returns>The handle retained by this pin until disposal.</returns>
    private SafeFileHandle OpenAndPin(string path)
    {
        SafeFileHandle? pending = CreateFileW(path, 0x80, 3, nint.Zero, 3, 0x02200000, nint.Zero);
        try
        {
            if (pending.IsInvalid)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            SafeFileHandle pinned = pending;
            this.handles.Add(pinned);
            pending = null;
            return pinned;
        }
        finally
        {
            pending?.Dispose();
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Information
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
}
