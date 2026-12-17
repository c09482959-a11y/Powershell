// <copyright file="AdapterOption.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;

/// <summary>Represents an observed adapter identifier and numeric option.</summary>
/// <param name="Id">The adapter identifier.</param>
/// <param name="Option">The observed numeric option.</param>
public sealed record AdapterOption(Guid Id, uint Option);
