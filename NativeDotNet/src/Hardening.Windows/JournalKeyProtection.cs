// <copyright file="JournalKeyProtection.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

// User-bound protection primitive; not an installed privileged key store.
// A protected blob and an independently trusted generation are still required.

/// <summary>Provides a user-bound protection primitive; does not constitute an installed privileged key store.</summary>
public static class JournalKeyProtection
{
    /// <summary>Protects the supplied key in the supplied operation context.</summary>
    /// <param name="key">The supplied key bytes.</param>
    /// <param name="operation">The operation identifier.</param>
    /// <returns>The protected representation.</returns>
    public static byte[] Protect(ReadOnlySpan<byte> key, Guid operation)
    {
        if (key.Length != 32)
        {
            throw new ArgumentException("Expected a 256-bit key.", nameof(key));
        }

        return Transform(key, operation, protect: true);
    }

    /// <summary>Recovers key bytes from the supplied protected representation in the supplied operation context.</summary>
    /// <param name="protectedKey">The protected representation.</param>
    /// <param name="operation">The operation identifier.</param>
    /// <returns>The recovered key bytes.</returns>
    public static byte[] Unprotect(ReadOnlySpan<byte> protectedKey, Guid operation)
    {
        if (protectedKey.Length is < 1 or > 16384)
        {
            throw new InvalidDataException("Invalid protected key size.");
        }

        return Transform(protectedKey, operation, protect: false);
    }

    private static byte[] Transform(ReadOnlySpan<byte> source, Guid operation, bool protect)
    {
        if (operation == Guid.Empty)
        {
            throw new ArgumentException("Missing operation identity.", nameof(operation));
        }

        byte[] input = source.ToArray();
        byte[] entropy = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("Hardening.JournalKey.v1:" + operation.ToString("D")));
        GCHandle pinnedInput = default, pinnedEntropy = default;
        Blob output = default;
        try
        {
            pinnedInput = GCHandle.Alloc(input, GCHandleType.Pinned);
            pinnedEntropy = GCHandle.Alloc(entropy, GCHandleType.Pinned);
            var data = new Blob { Size = input.Length, Data = pinnedInput.AddrOfPinnedObject() };
            var context = new Blob { Size = entropy.Length, Data = pinnedEntropy.AddrOfPinnedObject() };
            bool ok = TransformNative(protect, ref data, ref context, out output);
            if (!ok)
            {
                throw new CryptographicException("Windows key protection failed.", new Win32Exception(Marshal.GetLastWin32Error()));
            }

            if (output.Data == nint.Zero || output.Size < 1 || output.Size > 16384 || (!protect && output.Size != 32))
            {
                throw new CryptographicException("Unexpected protected-key output.");
            }

            var result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, result.Length);
            return result;
        }
        finally
        {
            if (output.Data != nint.Zero)
            {
                if (output.Size > 0 && output.Size <= 16384)
                {
                    for (int i = 0; i < output.Size; i++)
                    {
                        Marshal.WriteByte(output.Data, i, 0);
                    }
                }

                _ = LocalFree(output.Data);
            }

            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(entropy);
            if (pinnedEntropy.IsAllocated)
            {
                pinnedEntropy.Free();
            }

            if (pinnedInput.IsAllocated)
            {
                pinnedInput.Free();
            }
        }
    }

    private static bool TransformNative(bool protect, ref Blob data, ref Blob context, out Blob output)
    {
        const uint noUi = 1;
        if (protect)
        {
            return CryptProtectData(ref data, "Hardening journal fixture key", ref context, nint.Zero, nint.Zero, noUi, out output);
        }

        return CryptUnprotectData(ref data, nint.Zero, ref context, nint.Zero, nint.Zero, noUi, out output);
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref Blob input, string description, ref Blob entropy, nint reserved, nint prompt, uint flags, out Blob output);

    [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref Blob input, nint description, ref Blob entropy, nint reserved, nint prompt, uint flags, out Blob output);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint LocalFree(nint memory);

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob
    {
        public int Size;
        public nint Data;
    }
}
