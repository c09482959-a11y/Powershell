// <copyright file="OpenedFileIdentity.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Runtime.InteropServices;

using Microsoft.Win32.SafeHandles;

/// <summary>The identity of one Windows filesystem object observed through an open handle.</summary>
/// <param name="VolumeSerial">The copied, non-authorizing VolumeSerial source value; does not establish effective Windows policy.</param>
/// <param name="FileIndex">The copied, non-authorizing FileIndex source value; does not establish effective Windows policy.</param>
/// <param name="CanonicalPath">The copied, non-authorizing CanonicalPath source value; does not establish effective Windows policy.</param>
public sealed record OpenedFileIdentity(uint VolumeSerial, ulong FileIndex, string CanonicalPath);
