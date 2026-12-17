// <copyright file="ReadOnlyScanItem.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Application;

using Hardening.Windows;

/// <summary>Contains a single read-only policy and live observation without granting write authority.</summary>
/// <param name="Id">The admitted catalog identifier.</param>
/// <param name="Policy">The observed policy or an explicitly unknown result.</param>
/// <param name="Live">The observed live value or an explicitly unknown result.</param>
public sealed record ReadOnlyScanItem(string Id, PolicyObservation Policy, RegistryObservation Live);
