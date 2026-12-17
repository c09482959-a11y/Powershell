// <copyright file="RegistryPolRecoverySnapshotInspectorContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using Hardening.Application;
using Hardening.Domain;
using Hardening.Persistence;
using Hardening.Windows;
using Xunit;

/// <summary>Tests cross-binding of authenticated snapshots and read-only in-memory transaction captures.</summary>
public sealed class RegistryPolRecoverySnapshotInspectorContracts
{
    private static readonly CatalogEntry[] Machine = Catalog.LoadEmbedded()
        .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "Computer", StringComparison.Ordinal)).ToArray();

    /// <summary>A valid envelope bound to the exact original classifies a matching original observation.</summary>
    [Fact]
    public void CorrectAuthenticatedBaselineMatchesCaptured()
    {
        var baseline = EmptyPolicy();
        var operation = Guid.NewGuid();
        var rehearsal = RegistryPolTransactionRehearsal.Create(baseline, [Machine[0]], "Computer", operation);
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = AuthenticatedPolicySnapshot.Seal(baseline, operation, 3, key);
            Assert.Equal(
                RegistryPolObservedState.MatchesCaptured,
                RegistryPolRecoverySnapshotInspector.Assess(rehearsal, envelope, 3, key, baseline));
            Assert.False(rehearsal.ExecutionAuthorized);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>An exact proposed state remains a diagnostic, not an authority to commit.</summary>
    [Fact]
    public void CorrectAuthenticatedBaselineCanClassifyProposed()
    {
        var rehearsal = CreateRehearsal();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = Snapshot(rehearsal, 1, key);
            Assert.Equal(
                RegistryPolObservedState.MatchesProposed,
                RegistryPolRecoverySnapshotInspector.Assess(
                    rehearsal, envelope, 1, key, rehearsal.CopyFinalCandidate()));
            Assert.False(rehearsal.CapturedJournal.Committed);
            Assert.False(rehearsal.ExecutionAuthorized);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Intermediate observation never implies verified journal phases.</summary>
    [Fact]
    public void IntermediateObservationRemainsNonAuthoritative()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(
            EmptyPolicy(), [Machine[0], Machine[1]], "Computer", Guid.NewGuid());
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = Snapshot(rehearsal, 9, key);
            var firstStep = RegistryPolCandidateEncoder.Encode([Machine[0]], "Computer");
            Assert.Equal(
                RegistryPolObservedState.MatchesIntermediate,
                RegistryPolRecoverySnapshotInspector.Assess(rehearsal, envelope, 9, key, firstStep));
            Assert.False(rehearsal.CapturedJournal.Committed);
            Assert.False(rehearsal.ExecutionAuthorized);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>A fully authenticated but different policy may not impersonate the captured original.</summary>
    [Fact]
    public void SameKeySameOperationDifferentOriginalIsRejected()
    {
        var rehearsal = CreateRehearsal();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var alternate = RegistryPolCandidateEncoder.Encode([Machine[1]], "Computer");
            var validCiphertext = AuthenticatedPolicySnapshot.Seal(
                alternate, rehearsal.CapturedJournal.OperationId, 1, key);
            Assert.Throws<InvalidDataException>(() => RegistryPolRecoverySnapshotInspector.Assess(
                rehearsal, validCiphertext, 1, key, null));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>A cross-operation envelope is not an admissible original for the current rehearsal.</summary>
    [Fact]
    public void CrossOperationSnapshotIsRejected()
    {
        var rehearsal = CreateRehearsal();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var foreign = AuthenticatedPolicySnapshot.Seal(
                rehearsal.CopyCapturedPolicy(), Guid.NewGuid(), 1, key);
            Assert.Throws<InvalidDataException>(() => RegistryPolRecoverySnapshotInspector.Assess(
                rehearsal, foreign, 1, key, null));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>A caller-provided generation must match the authenticated recorded generation.</summary>
    [Fact]
    public void CrossGenerationSnapshotIsRejected()
    {
        var rehearsal = CreateRehearsal();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = Snapshot(rehearsal, 8, key);
            Assert.Throws<InvalidDataException>(() => RegistryPolRecoverySnapshotInspector.Assess(
                rehearsal, envelope, 9, key, null));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Unexpected ciphertext modification cannot pass the independent baseline check.</summary>
    [Fact]
    public void TamperedEncryptedSnapshotIsRejected()
    {
        var rehearsal = CreateRehearsal();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = Snapshot(rehearsal, 1, key);
            envelope[^1] ^= 1;
            Assert.Throws<InvalidDataException>(() => RegistryPolRecoverySnapshotInspector.Assess(
                rehearsal, envelope, 1, key, null));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>The correct envelope cannot be opened with a different key.</summary>
    [Fact]
    public void WrongEncryptionKeyIsRejected()
    {
        var rehearsal = CreateRehearsal();
        var key = RandomNumberGenerator.GetBytes(32);
        var wrong = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = Snapshot(rehearsal, 1, key);
            Assert.Throws<InvalidDataException>(() => RegistryPolRecoverySnapshotInspector.Assess(
                rehearsal, envelope, 1, wrong, null));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(wrong);
        }
    }

    /// <summary>Missing policy observation is explicitly unknown rather than evidence of success.</summary>
    [Fact]
    public void MissingObservationIsUnknown()
    {
        var rehearsal = CreateRehearsal();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            Assert.Equal(
                RegistryPolObservedState.Unknown,
                RegistryPolRecoverySnapshotInspector.Assess(
                    rehearsal, Snapshot(rehearsal, 1, key), 1, key, null));
            Assert.False(rehearsal.ExecutionAuthorized);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Unrecorded foreign policy changes remain divergence despite an authentic original backup.</summary>
    [Fact]
    public void DivergentObservationIsNeverAdmitted()
    {
        var rehearsal = CreateRehearsal();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var foreign = RegistryPolCandidateEncoder.Encode([Machine[1]], "Computer");
            Assert.Equal(
                RegistryPolObservedState.Diverged,
                RegistryPolRecoverySnapshotInspector.Assess(
                    rehearsal, Snapshot(rehearsal, 1, key), 1, key, foreign));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Even a matching original and desired policy has no execution rights.</summary>
    [Fact]
    public void UnchangedPolicyRemainsNonAuthoritative()
    {
        var original = RegistryPolCandidateEncoder.Encode([Machine[0]], "Computer");
        var rehearsal = RegistryPolTransactionRehearsal.Create(
            original, [Machine[0]], "Computer", Guid.NewGuid());
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            Assert.Equal(
                RegistryPolObservedState.MatchesBoth,
                RegistryPolRecoverySnapshotInspector.Assess(
                    rehearsal, Snapshot(rehearsal, 1, key), 1, key, original));
            Assert.False(rehearsal.ExecutionAuthorized);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Neither a recovered snapshot nor an observed buffer is changed by inspection.</summary>
    [Fact]
    public void InspectionPreservesInputBuffers()
    {
        var rehearsal = CreateRehearsal();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = Snapshot(rehearsal, 1, key);
            var envelopeCopy = (byte[])envelope.Clone();
            var observed = rehearsal.CopyFinalCandidate();
            var observedCopy = (byte[])observed.Clone();
            Assert.Equal(
                RegistryPolObservedState.MatchesProposed,
                RegistryPolRecoverySnapshotInspector.Assess(rehearsal, envelope, 1, key, observed));
            Assert.Equal(envelopeCopy, envelope);
            Assert.Equal(observedCopy, observed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Null inputs fail explicitly instead of producing false recovery readiness.</summary>
    [Fact]
    public void NullRehearsalOrEnvelopeFailsClosed()
    {
        var rehearsal = CreateRehearsal();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = Snapshot(rehearsal, 1, key);
            Assert.Throws<ArgumentNullException>(() => RegistryPolRecoverySnapshotInspector.Assess(
                null!, envelope, 1, key, null));
            Assert.Throws<ArgumentNullException>(() => RegistryPolRecoverySnapshotInspector.Assess(
                rehearsal, null!, 1, key, null));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static RegistryPolTransactionRehearsal CreateRehearsal() =>
        RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0]], "Computer", Guid.NewGuid());

    private static byte[] Snapshot(RegistryPolTransactionRehearsal rehearsal, ulong generation, byte[] key) =>
        AuthenticatedPolicySnapshot.Seal(
            rehearsal.CopyCapturedPolicy(),
            rehearsal.CapturedJournal.OperationId,
            generation,
            key);

    private static byte[] EmptyPolicy() => [80, 82, 101, 103, 1, 0, 0, 0];
}
