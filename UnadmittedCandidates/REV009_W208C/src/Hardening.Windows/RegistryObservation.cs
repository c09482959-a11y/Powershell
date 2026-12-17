// <copyright file="RegistryObservation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using System.Security;
using System.Security.Principal;
using Hardening.Domain;
using Microsoft.Win32;

/// <summary>Represents a registry observation and whether its value is known.</summary>
/// <param name="Display">The display text for the registry observation.</param>
/// <param name="Known">Whether the observation established a known value.</param>
public sealed record RegistryObservation(string Display, bool Known);
