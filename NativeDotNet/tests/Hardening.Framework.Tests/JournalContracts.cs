// <copyright file="JournalContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Xunit;

/// <summary>Checks journal transition and integrity contracts using isolated fixtures.</summary>
public sealed class JournalContracts
{
    private static readonly string Before = new('a', 64);
    private static readonly string Desired = new('b', 64);

    /// <summary>Verifies that read-only DISM and journal coordination use dedicated .NET lock primitives.</summary>
    /// <param name="kind">The independently verified coordination site.</param>
    [Theory]
    [InlineData("journal")]
    [InlineData("dism")]
    public void CoordinationUsesDedicatedLock(string kind)
    {
        var (owner, fieldName, flags) = kind switch
        {
            "journal" => (typeof(JournalFileStore), "gate", BindingFlags.NonPublic | BindingFlags.Instance),
            "dism" => (typeof(LocalFeatureReader), "DismLock", BindingFlags.NonPublic | BindingFlags.Static),
            _ => throw new InvalidOperationException("Unknown coordination fixture."),
        };
        var field = owner.GetField(fieldName, flags);
        Assert.NotNull(field);
        Assert.Equal(typeof(Lock), field.FieldType);
    }

    /// <summary>Checks that commit requires recorded intent and verification and that completed journals reject new intent.</summary>
    [Fact]
    public void CommitRequiresIntentAndVerification()
    {
        var captured = Capture();
        Assert.Throws<InvalidOperationException>(captured.Commit);
        Assert.Throws<InvalidOperationException>(() => captured.RecordVerification("R001", Desired));
        var intent = captured.RecordIntent("R001", Before);
        Assert.True(intent.RequiresReconciliation);
        Assert.Throws<InvalidOperationException>(() => intent.RecordIntent("R001", Before));
        Assert.Throws<InvalidOperationException>(intent.Commit);
        var committed = intent.RecordVerification("R001", Desired).Commit();
        Assert.True(committed.Committed);
        Assert.False(committed.RequiresReconciliation);
        Assert.Throws<InvalidOperationException>(() => committed.RecordIntent("R001", Before));
    }

    /// <summary>Checks that a mismatched baseline cannot record intent.</summary>
    [Fact]
    public void BaselineDriftCannotRecordIntent()
    {
        var journal = Capture();
        Assert.Throws<InvalidOperationException>(() => journal.RecordIntent("R001", Desired));
        Assert.False(journal.RequiresReconciliation);
    }

    /// <summary>Checks rejection of an altered fixture envelope.</summary>
    /// <param name="index">The fixture byte index to alter.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    [InlineData(32)]
    public void TamperedEnvelopeIsRejected(int index)
    {
        var catalog = Catalog.LoadEmbedded();
        var journal = Capture();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = AuthenticatedJournal.Seal(journal, 1, key);
            envelope[index] ^= 1;
            Assert.Throws<InvalidDataException>(() => AuthenticatedJournal.Open(envelope, journal.OperationId, 1, key, catalog));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Checks that the independently supplied anchor remains required for journal acceptance.</summary>
    [Fact]
    public void ValidAuthenticationDoesNotOverrideIndependentAnchor()
    {
        var catalog = Catalog.LoadEmbedded();
        var captured = Capture();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var original = AuthenticatedJournal.Seal(captured, 1, key);
            var anchor = new JournalAnchor(captured.OperationId, 1, Convert.ToHexString(SHA256.HashData(original)));
            var alternative = AuthenticatedJournal.Seal(captured.RecordIntent("R001", Before), 1, key);
            Assert.Throws<InvalidDataException>(() => JournalAnchorValidation.Open(alternative, anchor, key, catalog));
            Assert.Equal(StepPhase.Captured, Assert.Single(JournalAnchorValidation.Open(original, anchor, key, catalog).Steps).Phase);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Rejects invalid, including null, external anchor digest metadata before authenticating any journal.</summary>
    /// <param name="digest">The invalid digest supplied by the fixture.</param>
    [Theory]
    [InlineData("")]
    [InlineData("not-a-sha256")]
    public void MalformedExternalAnchorDigestIsRejected(string digest)
    {
        var anchor = new JournalAnchor(Guid.NewGuid(), 1, digest);
        Assert.Throws<InvalidDataException>(() => JournalAnchorValidation.Open(new byte[64], anchor, new byte[32], Catalog.LoadEmbedded()));
    }

    /// <summary>Rejects externally deserialized null anchor digest metadata without bypassing C# nullable checks.</summary>
    [Fact]
    public void NullExternalAnchorDigestIsRejected()
    {
        const string metadata = "{\"OperationId\":\"11111111-1111-1111-1111-111111111111\",\"Generation\":1,\"EnvelopeSha256\":null}";
        var anchor = Assert.IsType<JournalAnchor>(JsonSerializer.Deserialize<JournalAnchor>(metadata));
        Assert.Throws<InvalidDataException>(() => JournalAnchorValidation.Open(new byte[64], anchor, new byte[32], Catalog.LoadEmbedded()));
    }

    /// <summary>Rejects malformed independently supplied anchor metadata and bounded envelope sizes before journal authentication.</summary>
    /// <param name="variant">The malformed anchor or envelope field.</param>
    [Theory]
    [InlineData("empty-operation")]
    [InlineData("zero-generation")]
    [InlineData("short-envelope")]
    [InlineData("oversized-envelope")]
    public void InvalidExternalAnchorOrEnvelopeIsRejected(string variant)
    {
        var operation = string.Equals(variant, "empty-operation", StringComparison.Ordinal) ? Guid.Empty : Guid.NewGuid();
        ulong generation = string.Equals(variant, "zero-generation", StringComparison.Ordinal) ? 0UL : 1UL;
        byte[] envelope = variant switch
        {
            "short-envelope" => new byte[63],
            "oversized-envelope" => new byte[500_065],
            _ => new byte[64],
        };
        var anchor = new JournalAnchor(operation, generation, new string('a', 64));
        var error = Assert.Throws<InvalidDataException>(() => JournalAnchorValidation.Open(envelope, anchor, new byte[32], Catalog.LoadEmbedded()));
        Assert.Equal("Invalid anchor or envelope.", error.Message);
    }

    /// <summary>Rejects malformed authenticated journal envelope prerequisites without accepting untrusted state.</summary>
    /// <param name="variant">The invalid authenticated envelope field.</param>
    [Theory]
    [InlineData("empty-operation")]
    [InlineData("zero-generation")]
    [InlineData("short-envelope")]
    [InlineData("oversized-envelope")]
    public void InvalidAuthenticatedJournalEnvelopeIsRejected(string variant)
    {
        var operation = string.Equals(variant, "empty-operation", StringComparison.Ordinal) ? Guid.Empty : Guid.NewGuid();
        ulong generation = string.Equals(variant, "zero-generation", StringComparison.Ordinal) ? 0UL : 1UL;
        byte[] envelope = variant switch
        {
            "short-envelope" => new byte[63],
            "oversized-envelope" => new byte[500_065],
            _ => new byte[64],
        };
        var error = Assert.Throws<InvalidDataException>(() => AuthenticatedJournal.Open(envelope, operation, generation, new byte[32], Catalog.LoadEmbedded()));
        Assert.Equal("Invalid journal envelope.", error.Message);
    }

    /// <summary>Rejects unknown or case-aliased recovery observation identities before reporting policy recovery.</summary>
    /// <param name="key">The invalid observation identifier.</param>
    [Theory]
    [InlineData("r001")]
    [InlineData("R999")]
    public void UnknownRecoveryObservationIdentityIsRejected(string key)
    {
        var observed = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            [key] = Before,
        };
        Assert.Throws<InvalidDataException>(() => RecoveryAssessment.Assess(Capture(), observed));
    }

    /// <summary>Preserves fail-closed classification for unavailable, malformed and valid observations.</summary>
    /// <param name="variant">The observed digest fixture.</param>
    /// <param name="expected">The exact read-only recovery disposition.</param>
    [Theory]
    [InlineData("absent", RecoveryDisposition.Unknown)]
    [InlineData("null", RecoveryDisposition.Unknown)]
    [InlineData("empty", RecoveryDisposition.Unknown)]
    [InlineData("short", RecoveryDisposition.Unknown)]
    [InlineData("non-hex", RecoveryDisposition.Unknown)]
    [InlineData("captured", RecoveryDisposition.MatchesCaptured)]
    [InlineData("captured-uppercase", RecoveryDisposition.MatchesCaptured)]
    [InlineData("desired", RecoveryDisposition.MatchesDesired)]
    [InlineData("diverged", RecoveryDisposition.Diverged)]
    public void RecoveryObservationDigestIsNotMistakenForTrustedState(string variant, RecoveryDisposition expected)
    {
        string? observed = variant switch
        {
            "absent" or "null" => null,
            "empty" => string.Empty,
            "short" => new string('a', 63),
            "non-hex" => new string('z', 64),
            "captured" => Before,
            "captured-uppercase" => new string('A', 64),
            "desired" => Desired,
            "diverged" => new string('c', 64),
            _ => throw new InvalidOperationException("Unexpected observation case."),
        };
        var observations = new Dictionary<string, string?>(StringComparer.Ordinal);
        if (!string.Equals(variant, "absent", StringComparison.Ordinal))
        {
            observations.Add("R001", observed);
        }

        var captured = Capture();
        var assessment = Assert.Single(RecoveryAssessment.Assess(captured, observations));
        Assert.Equal(expected, assessment.Disposition);
        Assert.Equal("R001", assessment.Id);
        Assert.Equal(StepPhase.Captured, assessment.Phase);
        Assert.False(captured.Committed);
    }

    /// <summary>Rejects altered control metadata despite a caller claiming the correct original catalog digest.</summary>
    /// <param name="field">The catalog property the fixture intentionally changes.</param>
    [Theory]
    [InlineData("Key")]
    [InlineData("Value")]
    [InlineData("Kind")]
    [InlineData("Label")]
    public void ModifiedCatalogCannotBeBoundToOriginalRecoveryIdentity(string field)
    {
        var rows = Catalog.LoadEmbedded().ToArray();
        rows[0] = field switch
        {
            "Key" => rows[0] with { Key = "untrusted-key" },
            "Value" => rows[0] with { Value = "DWORD:2147483647" },
            "Kind" => rows[0] with { Kind = "Local" },
            "Label" => rows[0] with { Label = "Untrusted display and security mapping" },
            _ => throw new InvalidOperationException("Unexpected test field."),
        };
        Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, [new CapturedStep(rows[0].Id, Before, Desired, StepPhase.Captured)], rows));
    }

    /// <summary>Rejects a duplicated control identity masquerading as a complete recovery catalog.</summary>
    [Fact]
    public void DuplicateReferenceIdentityCannotCaptureRecovery()
    {
        var rows = Catalog.LoadEmbedded().ToArray();
        rows[1] = rows[0];
        Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, [new CapturedStep(rows[0].Id, Before, Desired, StepPhase.Captured)], rows));
    }

    /// <summary>Rejects a missing reference catalog record before constructing immutable recovery evidence.</summary>
    [Fact]
    public void NullReferenceCatalogEntryCannotCaptureRecovery()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog.SetValue(null, 0);
        Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, [new CapturedStep("R001", Before, Desired, StepPhase.Captured)], catalog));
    }

    /// <summary>Rejects a missing captured-step population explicitly.</summary>
    [Fact]
    public void NullRecoveryCapturePopulationIsRejected()
    {
        Assert.Throws<ArgumentNullException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, null!, Catalog.LoadEmbedded()));
    }

    /// <summary>Rejects absent or malformed captured-step identities before accepting a journal.</summary>
    /// <param name="invalidId">The malformed captured-step identity.</param>
    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public void MissingCapturedStepIdentityCannotBeAdmitted(string invalidId)
    {
        Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, [new CapturedStep(invalidId, Before, Desired, StepPhase.Captured)], Catalog.LoadEmbedded()));
    }

    /// <summary>Rejects a null captured-step object rather than classifying it as validated recovery state.</summary>
    [Fact]
    public void NullCapturedStepCannotBeAdmitted()
    {
        Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, [null], Catalog.LoadEmbedded()));
    }

    /// <summary>Requires an independently supplied anchor before a recovery assessment may report any comparison.</summary>
    [Fact]
    public void AnchoredAssessmentRejectsAuthenticatedAlternative()
    {
        var catalog = Catalog.LoadEmbedded();
        var captured = Capture();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = AuthenticatedJournal.Seal(captured, 1, key);
            var anchor = new JournalAnchor(captured.OperationId, 1, Convert.ToHexString(SHA256.HashData(envelope)));
            var observed = new Dictionary<string, string?>(StringComparer.Ordinal) { ["R001"] = Desired };
            var row = Assert.Single(RecoveryAssessment.AssessAnchored(envelope, anchor, key, catalog, observed));
            Assert.Equal(RecoveryDisposition.MatchesDesired, row.Disposition);
            Assert.Equal("R001", row.Id);
            Assert.Equal(StepPhase.Captured, row.Phase);
            Assert.False(captured.Committed);
            var alternate = AuthenticatedJournal.Seal(captured.RecordIntent("R001", Before), 1, key);
            Assert.Throws<InvalidDataException>(() => RecoveryAssessment.AssessAnchored(alternate, anchor, key, catalog, observed));
            Assert.Throws<InvalidDataException>(() => RecoveryAssessment.AssessAnchored(envelope, anchor with { Generation = 2 }, key, catalog, observed));
            Assert.Throws<InvalidDataException>(() => RecoveryAssessment.AssessAnchored(envelope, anchor with { OperationId = Guid.NewGuid() }, key, catalog, observed));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Rejects unknown observation identities even when the journal envelope is correctly anchored.</summary>
    [Fact]
    public void AnchoredAssessmentRejectsUnknownObservationIdentity()
    {
        var catalog = Catalog.LoadEmbedded();
        var captured = Capture();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var envelope = AuthenticatedJournal.Seal(captured, 1, key);
            var anchor = new JournalAnchor(captured.OperationId, 1, Convert.ToHexString(SHA256.HashData(envelope)));
            var forged = new Dictionary<string, string?>(StringComparer.Ordinal) { ["r001"] = Before };
            Assert.Throws<InvalidDataException>(() => RecoveryAssessment.AssessAnchored(envelope, anchor, key, catalog, forged));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static RecoveryJournal Capture()
    {
        return RecoveryJournal.Capture(
            Guid.NewGuid(),
            Catalog.ExpectedHash,
            [new CapturedStep("R001", Before, Desired, StepPhase.Captured)],
            Catalog.LoadEmbedded());
    }
}
