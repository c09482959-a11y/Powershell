// <copyright file="OpenedFileInspection.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Runtime.InteropServices;

using Microsoft.Win32.SafeHandles;

/// <summary>One read-only handle observation. This is never write or storage authorization.</summary>
/// <param name="Accepted">The copied, non-authorizing Accepted source value; does not establish effective Windows policy.</param>
/// <param name="Reason">The copied, non-authorizing Reason source value; does not establish effective Windows policy.</param>
/// <param name="Identity">The copied, non-authorizing Identity source value; does not establish effective Windows policy.</param>
public sealed record OpenedFileInspection(bool Accepted, string Reason, OpenedFileIdentity? Identity);
