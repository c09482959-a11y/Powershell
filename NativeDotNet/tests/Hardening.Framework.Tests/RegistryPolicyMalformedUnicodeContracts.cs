// <copyright file="RegistryPolicyMalformedUnicodeContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Hardening.Windows;
using Xunit;

/// <summary>Rejects malformed UTF-16 Registry.pol evidence using the documented parser exception contract.</summary>
public sealed class RegistryPolicyMalformedUnicodeContracts
{
    /// <summary>Every malformed UTF-16 location fails with a policy input exception, never raw decoder behavior.</summary>
    /// <param name="location">Invalid policy identity or data location.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void InvalidSurrogateHasUniformInvalidDataException(int location)
    {
        var validKey = Encoding.Unicode.GetBytes("Software\\Test\0");
        var validName = Encoding.Unicode.GetBytes("Setting\0");
        var invalidUtf16 = new byte[] { 0, 0xD8, 0, 0 };
        byte[] key = location == 0 ? invalidUtf16 : validKey;
        byte[] name = location == 1 ? invalidUtf16 : validName;
        uint type = location == 2 ? 1u : 4u;
        byte[] value = location == 2 ? invalidUtf16 : new byte[] { 1, 0, 0, 0 };

        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, Encoding.Unicode, leaveOpen: true))
        {
            writer.Write(Encoding.ASCII.GetBytes("PReg"));
            writer.Write(1u);
            writer.Write((ushort)'[');
            writer.Write(key);
            writer.Write((ushort)';');
            writer.Write(name);
            writer.Write((ushort)';');
            writer.Write(type);
            writer.Write((ushort)';');
            writer.Write((uint)value.Length);
            writer.Write((ushort)';');
            writer.Write(value);
            writer.Write((ushort)']');
        }

        Assert.Throws<InvalidDataException>(() => RegistryPolicy.Parse(stream.ToArray()));
    }
}
