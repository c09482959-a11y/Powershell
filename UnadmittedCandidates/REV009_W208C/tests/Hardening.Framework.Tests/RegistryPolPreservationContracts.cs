// <copyright file="RegistryPolPreservationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Buffers.Binary;
using System.Text;
using Hardening.Domain;
using Hardening.Windows;
using Xunit;

/// <summary>Independent fail-closed tests for in-memory Registry.pol preservation preflight.</summary>
public sealed class RegistryPolPreservationContracts
{
    private static readonly CatalogEntry[] Machine = Catalog.LoadEmbedded()
        .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "Computer", StringComparison.Ordinal)).ToArray();

    /// <summary>Accepts a selected target added to an empty policy file, but never authorizes deployment.</summary>
    [Fact]
    public void EmptyFileWithExactNewControlPreservesUnmanaged()
    {
        var check = RegistryPolPreservationInspector.Inspect(
            Header(), RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer"), new[] { Machine[0] }, "Computer");
        Assert.True(check.StructurallyPreserves);
        Assert.Single(check.Blockers);
        Assert.Contains("no policy write is authorized", check.Blockers[0], StringComparison.Ordinal);
    }

    /// <summary>Requires all existing unrelated bytes and records when appending a target.</summary>
    [Fact]
    public void ExistingUnmanagedRecordIsPreservedWhenAddingTarget()
    {
        var before = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        var candidate = RegistryPolCandidateEncoder.Encode(new[] { Machine[0], Machine[1] }, "Computer");
        var check = RegistryPolPreservationInspector.Inspect(before, candidate, new[] { Machine[1] }, "Computer");
        Assert.True(check.StructurallyPreserves);
        Assert.Single(check.Blockers);
    }

    /// <summary>Rejects silently erasing an existing unrelated policy while selecting another control.</summary>
    [Fact]
    public void UnmanagedRecordRemovalFailsClosed()
    {
        var before = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        var candidate = RegistryPolCandidateEncoder.Encode(new[] { Machine[1] }, "Computer");
        var report = RegistryPolPreservationInspector.Inspect(before, candidate, new[] { Machine[1] }, "Computer");
        Assert.False(report.StructurallyPreserves);
        Assert.Contains(report.Blockers, problem => problem.Contains("removed", StringComparison.Ordinal));
    }

    /// <summary>Rejects a changed prior value even if the proposed file remains structurally parseable.</summary>
    [Fact]
    public void UnmanagedValueChangeFailsClosed()
    {
        var before = RegistryPolCandidateEncoder.Encode(new[] { Machine[0], Machine[1] }, "Computer");
        var after = (byte[])before.Clone();
        var oldRecord = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        int valueOffset = oldRecord.Length - 6;
        BinaryPrimitives.WriteUInt32LittleEndian(after.AsSpan(valueOffset, 4), 22U);
        Assert.Equal(2, RegistryPolicy.Parse(after).RecordCount);
        var report = RegistryPolPreservationInspector.Inspect(before, after, new[] { Machine[1] }, "Computer");
        Assert.False(report.StructurallyPreserves);
    }

    /// <summary>Allows only the admitted replacement bytes for a selected control.</summary>
    [Fact]
    public void SelectedControlMayChangeToExactCatalogValue()
    {
        var before = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        var changed = (byte[])before.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(changed.AsSpan(changed.Length - 6, 4), 19U);
        var report = RegistryPolPreservationInspector.Inspect(
            changed, before, new[] { Machine[0] }, "Computer");
        Assert.True(report.StructurallyPreserves);
        Assert.Single(report.Blockers);
    }

    /// <summary>Rejects a selected control that is missing, mutated or not precisely encoded.</summary>
    [Fact]
    public void MissingOrIncorrectSelectedTargetFailsClosed()
    {
        var before = Header();
        var target = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        var altered = (byte[])target.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(altered.AsSpan(altered.Length - 6, 4), 19U);
        Assert.False(RegistryPolPreservationInspector.Inspect(before, Header(), new[] { Machine[0] }, "Computer").StructurallyPreserves);
        Assert.False(RegistryPolPreservationInspector.Inspect(before, altered, new[] { Machine[0] }, "Computer").StructurallyPreserves);
    }

    /// <summary>Rejects newly added unmanaged controls even when their binary representation is valid.</summary>
    [Fact]
    public void UnmanagedNewRecordFailsClosed()
    {
        var before = Header();
        var candidate = RegistryPolCandidateEncoder.Encode(new[] { Machine[0], Machine[1] }, "Computer");
        var report = RegistryPolPreservationInspector.Inspect(before, candidate, new[] { Machine[1] }, "Computer");
        Assert.False(report.StructurallyPreserves);
        Assert.Contains(report.Blockers, problem => problem.Contains("inserted", StringComparison.Ordinal));
    }

    /// <summary>Rejects reordered unrelated controls rather than treating registry order as irrelevant.</summary>
    [Fact]
    public void UnmanagedOrderChangeFailsClosed()
    {
        var original = RegistryPolCandidateEncoder.Encode(new[] { Machine[0], Machine[1] }, "Computer");
        var reordered = Combine(
            RegistryPolCandidateEncoder.Encode(new[] { Machine[1] }, "Computer"),
            RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer"),
            RegistryPolCandidateEncoder.Encode(new[] { Machine[2] }, "Computer"));
        var report = RegistryPolPreservationInspector.Inspect(original, reordered, new[] { Machine[2] }, "Computer");
        Assert.False(report.StructurallyPreserves);
        Assert.Contains(report.Blockers, problem => problem.Contains("order", StringComparison.Ordinal));
    }

    /// <summary>Selected existing records cannot move ahead of unchanged original records.</summary>
    [Fact]
    public void ExistingSelectedRecordCannotMoveBeforeUnmanaged()
    {
        var original = RegistryPolCandidateEncoder.Encode(new[] { Machine[0], Machine[1] }, "Computer");
        var reordered = Combine(
            RegistryPolCandidateEncoder.Encode(new[] { Machine[1] }, "Computer"),
            RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer"));
        Assert.False(RegistryPolPreservationInspector.Inspect(
            original, reordered, new[] { Machine[1] }, "Computer").StructurallyPreserves);
    }

    /// <summary>Selected existing records cannot move behind unchanged original records.</summary>
    [Fact]
    public void ExistingSelectedRecordCannotMoveAfterUnmanaged()
    {
        var original = RegistryPolCandidateEncoder.Encode(new[] { Machine[0], Machine[1] }, "Computer");
        var reordered = Combine(
            RegistryPolCandidateEncoder.Encode(new[] { Machine[1] }, "Computer"),
            RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer"));
        Assert.False(RegistryPolPreservationInspector.Inspect(
            original, reordered, new[] { Machine[0] }, "Computer").StructurallyPreserves);
    }

    /// <summary>New selected records must be appended after every original policy record.</summary>
    [Fact]
    public void NewSelectedRecordCannotPrecedeUnmanaged()
    {
        var original = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        var reordered = Combine(
            RegistryPolCandidateEncoder.Encode(new[] { Machine[1] }, "Computer"),
            RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer"));
        Assert.False(RegistryPolPreservationInspector.Inspect(
            original, reordered, new[] { Machine[1] }, "Computer").StructurallyPreserves);
    }

    /// <summary>Appended new records must follow exact admitted selection order.</summary>
    [Fact]
    public void NewSelectedRecordsCannotReverseSelectionOrder()
    {
        var original = Header();
        var reordered = Combine(
            RegistryPolCandidateEncoder.Encode(new[] { Machine[1] }, "Computer"),
            RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer"));
        Assert.False(RegistryPolPreservationInspector.Inspect(
            original, reordered, new[] { Machine[0], Machine[1] }, "Computer").StructurallyPreserves);
    }

    /// <summary>Rejects duplicate identities that the existing parser would merely mark uncertain.</summary>
    [Fact]
    public void DuplicateRecordFailsClosed()
    {
        var record = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        var duplicate = Combine(record, record);
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolPreservationInspector.Inspect(Header(), duplicate, new[] { Machine[0] }, "Computer"));
    }

    /// <summary>Rejects opaque legacy wildcard/deletion directives rather than reinterpreting their semantics.</summary>
    [Fact]
    public void LegacyDirectiveFailsClosed()
    {
        var record = Directive();
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolPreservationInspector.Inspect(record, record, new[] { Machine[0] }, "Computer"));
    }

    /// <summary>Rejects untrusted altered catalog identities and crossed user/machine scopes.</summary>
    [Fact]
    public void UnadmittedCatalogAndMixedScopesFailClosed()
    {
        var user = Catalog.LoadEmbedded().First(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "User", StringComparison.Ordinal));
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolPreservationInspector.Inspect(Header(), Header(), new[] { user }, "Computer"));
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolPreservationInspector.Inspect(Header(), Header(), new[] { Machine[0] with { Value = "DWORD:0" } }, "Computer"));
    }

    /// <summary>Input buffers are never modified and no machine state is consulted.</summary>
    [Fact]
    public void InputArraysAreNotMutated()
    {
        var before = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        var candidate = RegistryPolCandidateEncoder.Encode(new[] { Machine[0], Machine[1] }, "Computer");
        var first = (byte[])before.Clone();
        var second = (byte[])candidate.Clone();
        var report = RegistryPolPreservationInspector.Inspect(before, candidate, new[] { Machine[1] }, "Computer");
        Assert.True(report.StructurallyPreserves);
        Assert.Equal(first, before);
        Assert.Equal(second, candidate);
    }

    /// <summary>Composing from an empty policy matches the independent exact catalog encoder.</summary>
    [Fact]
    public void ComposerProducesExactCatalogCandidateFromEmptyBaseline()
    {
        var selected = new[] { Machine[0], Machine[1] };
        var output = RegistryPolPreservationInspector.ComposeCandidate(Header(), selected, "Computer");
        Assert.Equal(RegistryPolCandidateEncoder.Encode(selected, "Computer"), output);
    }

    /// <summary>Composing a target preserves an existing unrelated policy record byte for byte.</summary>
    [Fact]
    public void ComposerPreservesUnmanagedRecordBytes()
    {
        var before = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        var actual = RegistryPolPreservationInspector.ComposeCandidate(before, new[] { Machine[1] }, "Computer");
        var expected = RegistryPolCandidateEncoder.Encode(new[] { Machine[0], Machine[1] }, "Computer");
        Assert.Equal(expected, actual);
        Assert.Equal(2, RegistryPolicy.Parse(actual).RecordCount);
    }

    /// <summary>Only an exact selected target can replace a previously recorded value.</summary>
    [Fact]
    public void ComposerReplacesSelectedValueWithoutChangingUnmanaged()
    {
        var previous = RegistryPolCandidateEncoder.Encode(new[] { Machine[0], Machine[1] }, "Computer");
        var changed = (byte[])previous.Clone();
        int dwordOffset = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer").Length - 6;
        BinaryPrimitives.WriteUInt32LittleEndian(changed.AsSpan(dwordOffset, 4), 22U);
        var selected = new[] { Machine[0] };
        var restored = RegistryPolPreservationInspector.ComposeCandidate(changed, selected, "Computer");
        Assert.Equal(previous, restored);
        Assert.Equal(22U, BinaryPrimitives.ReadUInt32LittleEndian(changed.AsSpan(dwordOffset, 4)));
    }

    /// <summary>Repeated composition is stable and does not generate duplicate policy records.</summary>
    [Fact]
    public void ComposerIsIdempotent()
    {
        var input = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        var selected = new[] { Machine[1], Machine[2] };
        var first = RegistryPolPreservationInspector.ComposeCandidate(input, selected, "Computer");
        var second = RegistryPolPreservationInspector.ComposeCandidate(first, selected, "Computer");
        Assert.Equal(first, second);
        Assert.Equal(3, RegistryPolicy.Parse(second).RecordCount);
    }

    /// <summary>Duplicated baseline records are rejected instead of collapsed or overwritten.</summary>
    [Fact]
    public void ComposerFailsOnDuplicateBaselineIdentity()
    {
        var record = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        Assert.Throws<InvalidDataException>(() => RegistryPolPreservationInspector.ComposeCandidate(
            Combine(record, record), new[] { Machine[1] }, "Computer"));
    }

    /// <summary>Unsupported policy directives are rejected before building candidate bytes.</summary>
    [Fact]
    public void ComposerFailsOnLegacyWildcardDirective()
    {
        Assert.Throws<InvalidDataException>(() => RegistryPolPreservationInspector.ComposeCandidate(
            Directive(), new[] { Machine[0] }, "Computer"));
    }

    /// <summary>Does not trust a caller's altered catalog row, even if the value is a valid DWORD.</summary>
    [Fact]
    public void ComposerRejectsTamperedCatalogEntries()
    {
        Assert.Throws<InvalidDataException>(() => RegistryPolPreservationInspector.ComposeCandidate(
            Header(), new[] { Machine[0] with { Value = "DWORD:9" } }, "Computer"));
    }

    /// <summary>Composition never mutates caller-owned input arrays or the original catalog.</summary>
    [Fact]
    public void ComposerDoesNotMutateBaselineBuffer()
    {
        var original = RegistryPolCandidateEncoder.Encode(new[] { Machine[0] }, "Computer");
        var snapshot = (byte[])original.Clone();
        var composed = RegistryPolPreservationInspector.ComposeCandidate(original, new[] { Machine[1] }, "Computer");
        Assert.Equal(snapshot, original);
        Assert.True(RegistryPolPreservationInspector.Inspect(original, composed, new[] { Machine[1] }, "Computer").StructurallyPreserves);
    }

    /// <summary>Unrelated opaque binary policy records are retained exactly, without normalization.</summary>
    [Fact]
    public void ComposerPreservesForeignOpaqueBinaryRecord()
    {
        var before = OpaqueBinaryRecord();
        var proposed = RegistryPolPreservationInspector.ComposeCandidate(before, new[] { Machine[0] }, "Computer");
        Assert.True(proposed.AsSpan(8, before.Length - 8).SequenceEqual(before.AsSpan(8)));
        Assert.Equal(2, RegistryPolicy.Parse(proposed).RecordCount);
        Assert.True(RegistryPolPreservationInspector.Inspect(
            before, proposed, new[] { Machine[0] }, "Computer").StructurallyPreserves);
    }

    private static byte[] OpaqueBinaryRecord()
    {
        using var bytes = new MemoryStream();
        using (var writer = new BinaryWriter(bytes, Encoding.Unicode, leaveOpen: true))
        {
            writer.Write(Header());
            writer.Write((ushort)'[');
            writer.Write(Encoding.Unicode.GetBytes("Software\\Policies\\ForeignApplication\0"));
            writer.Write((ushort)';');
            writer.Write(Encoding.Unicode.GetBytes("OpaqueSetting\0"));
            writer.Write((ushort)';');
            writer.Write(3U);
            writer.Write((ushort)';');
            writer.Write(3U);
            writer.Write((ushort)';');
            writer.Write(new byte[] { 0, 255, 42 });
            writer.Write((ushort)']');
        }

        return bytes.ToArray();
    }

    private static byte[] Header()
    {
        var result = new byte[8];
        "PReg"u8.CopyTo(result);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4, 4), 1U);
        return result;
    }

    private static byte[] Combine(params byte[][] records)
    {
        using var memory = new MemoryStream();
        memory.Write(Header());
        foreach (var record in records)
        {
            memory.Write(record.AsSpan(8));
        }

        return memory.ToArray();
    }

    private static byte[] Directive()
    {
        using var memory = new MemoryStream();
        using (var writer = new BinaryWriter(memory, Encoding.Unicode, leaveOpen: true))
        {
            writer.Write(Header());
            writer.Write((ushort)'[');
            writer.Write(Encoding.Unicode.GetBytes(Machine[0].Key + "\0"));
            writer.Write((ushort)';');
            writer.Write(Encoding.Unicode.GetBytes("**del.setting\0"));
            writer.Write((ushort)';');
            writer.Write(4U);
            writer.Write((ushort)';');
            writer.Write(4U);
            writer.Write((ushort)';');
            writer.Write(1U);
            writer.Write((ushort)']');
        }

        return memory.ToArray();
    }
}
