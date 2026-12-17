// <copyright file="PolicyObservation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Represents a policy observation and whether its value is known.</summary>
/// <param name="Display">The display text for the observation.</param>
/// <param name="Known">Whether the observation established a known value.</param>
public sealed record PolicyObservation(string Display, bool Known);
