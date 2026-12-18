// <copyright file="RegistryObservation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Represents a registry observation and whether its value is known.</summary>
/// <param name="Display">The display text for the registry observation.</param>
/// <param name="Known">Whether the observation established a known value.</param>
public sealed record RegistryObservation(string Display, bool Known);
