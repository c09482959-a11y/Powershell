// <copyright file="StepPhase.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Collections.ObjectModel;
using Hardening.Domain;

/// <summary>Identifies the recorded phase of a journal step.</summary>
public enum StepPhase
{
    /// <summary>The step has a recorded capture.</summary>
    Captured,

    /// <summary>The step has recorded intent.</summary>
    IntentRecorded,

    /// <summary>The step has recorded verification.</summary>
    Verified,
}
