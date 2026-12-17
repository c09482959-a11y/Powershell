// <copyright file="AccountObservation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;

/// <summary>Represents an observed account identity and account state.</summary>
/// <param name="Sid">The account security identifier.</param>
/// <param name="Domain">The reported account domain.</param>
/// <param name="Local">Whether the observed account is local.</param>
/// <param name="Disabled">Whether the observed account is disabled.</param>
public sealed record AccountObservation(string Sid, string Domain, bool Local, bool Disabled);
