// <copyright file="PreferenceCryptoDiagnosticReport.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security.Cryptography;

/// <summary>In-memory DPAPI self-diagnostic evidence. No persistence, file or policy authority.</summary>
/// <param name="SameUserRoundtripPassed">Whether transient same-user roundtrip succeeded.</param>
/// <param name="CorruptedCiphertextRejected">Whether ciphertext corruption was rejected.</param>
/// <param name="CorruptedWrappedKeyRejected">Whether wrapped-key corruption was rejected.</param>
/// <param name="IncorrectGenerationRejected">Whether generation mismatch was rejected.</param>
/// <param name="PersistenceAuthorized">Always false: diagnostics cannot authorize Save.</param>
public sealed record PreferenceCryptoDiagnosticReport(
    bool SameUserRoundtripPassed,
    bool CorruptedCiphertextRejected,
    bool CorruptedWrappedKeyRejected,
    bool IncorrectGenerationRejected,
    bool PersistenceAuthorized);
