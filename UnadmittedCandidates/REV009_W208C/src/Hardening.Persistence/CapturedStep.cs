// <copyright file="CapturedStep.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Collections.ObjectModel;
using Hardening.Domain;

/// <summary>Represents the recorded digests and phase of a captured journal step.</summary>
/// <param name="Id">The catalog entry identifier.</param>
/// <param name="BeforeDigest">The captured prior-state digest.</param>
/// <param name="DesiredDigest">The recorded desired-state digest.</param>
/// <param name="Phase">The recorded journal step phase.</param>
public sealed record CapturedStep(string Id, string BeforeDigest, string DesiredDigest, StepPhase Phase);
