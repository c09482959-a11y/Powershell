// <copyright file="JournalZeroizationIlContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Reflection;
using System.Reflection.Emit;
using System.Security.Cryptography;
using Xunit;

/// <summary>Verifies critical erasure operations are present in the compiled sensitive-data boundaries.</summary>
public sealed class JournalZeroizationIlContracts
{
    private static readonly Dictionary<ushort, OpCode> KnownOpCodes =
        typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field.FieldType == typeof(OpCode))
            .Select(field => (OpCode)field.GetValue(null)!)
            .ToDictionary(opcode => unchecked((ushort)opcode.Value));

    /// <summary>
    /// Closing a temporary ciphertext and a decrypted original needs explicit erasure;
    /// these are security invariants whose memory effects are not externally observable.
    /// </summary>
    /// <param name="name">The public journal boundary.</param>
    /// <param name="expectedCount">The minimum number of independently placed calls.</param>
    [Theory]
    [InlineData(nameof(JournalFileStore.StoreOriginalSnapshot), 1)]
    [InlineData(nameof(JournalFileStore.LoadOriginalSnapshot), 2)]
    [InlineData(nameof(JournalFileStore.AdvanceWithVerifiedOriginal), 1)]
    public void CompiledJournalBoundaryRetainsZeroMemoryCalls(string name, int expectedCount)
    {
        ExerciseSyntheticJournal();
        var method = typeof(JournalFileStore).GetMethod(name, BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(method);
        var body = method.GetMethodBody();
        Assert.NotNull(body);
        var il = body.GetILAsByteArray();
        Assert.NotNull(il);

        int count = 0;
        for (int offset = 0; offset < il.Length;)
        {
            ushort value = il[offset++];
            if (value == 0xFE)
            {
                Assert.True(offset < il.Length, "Truncated extended IL opcode.");
                value = (ushort)((value << 8) | il[offset++]);
            }

            Assert.True(KnownOpCodes.TryGetValue(value, out OpCode opcode), "Unrecognized IL opcode.");
            int size = OperandSize(opcode.OperandType, il, offset);
            Assert.InRange(offset + size, 0, il.Length);

            if (opcode.OperandType == OperandType.InlineMethod &&
                (value == unchecked((ushort)OpCodes.Call.Value) ||
                    value == unchecked((ushort)OpCodes.Callvirt.Value)))
            {
                int token = BitConverter.ToInt32(il, offset);
                var invoked = method.Module.ResolveMethod(token);
                if (invoked?.DeclaringType == typeof(CryptographicOperations) &&
                    string.Equals(invoked.Name, nameof(CryptographicOperations.ZeroMemory), StringComparison.Ordinal))
                {
                    count++;
                }
            }

            offset += size;
        }

        Assert.True(count >= expectedCount, $"{name} contains {count} explicit buffer-zeroization calls; required {expectedCount}.");
    }

    /// <summary>Both atomic journal write paths must flush physically, not only managed buffers.</summary>
    /// <param name="name">The private persistence boundary.</param>
    [Theory]
    [InlineData("Persist")]
    [InlineData("PersistOriginal")]
    public void CompiledJournalPersistenceRetainsFlushToDiskTrue(string name)
    {
        ExerciseSyntheticJournal();
        var method = typeof(JournalFileStore).GetMethod(name, BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(method);
        var body = method.GetMethodBody();
        Assert.NotNull(body);
        var il = body.GetILAsByteArray();
        Assert.NotNull(il);

        int durableCalls = 0;
        ushort prior = 0;
        for (int offset = 0; offset < il.Length;)
        {
            ushort value = il[offset++];
            if (value == 0xFE)
            {
                Assert.True(offset < il.Length, "Truncated IL opcode.");
                value = (ushort)((value << 8) | il[offset++]);
            }

            Assert.True(KnownOpCodes.TryGetValue(value, out OpCode opcode), "Unrecognized IL opcode.");
            int size = OperandSize(opcode.OperandType, il, offset);
            Assert.InRange(offset + size, 0, il.Length);
            if (opcode.OperandType == OperandType.InlineMethod &&
                (value == unchecked((ushort)OpCodes.Call.Value) ||
                    value == unchecked((ushort)OpCodes.Callvirt.Value)))
            {
                int token = BitConverter.ToInt32(il, offset);
                var invoked = method.Module.ResolveMethod(token);
                if (invoked?.DeclaringType == typeof(FileStream) &&
                    string.Equals(invoked.Name, nameof(FileStream.Flush), StringComparison.Ordinal) &&
                    invoked.GetParameters() is [{ ParameterType: var type }] && type == typeof(bool))
                {
                    Assert.Equal(unchecked((ushort)OpCodes.Ldc_I4_1.Value), prior);
                    durableCalls++;
                }
            }

            prior = value;
            offset += size;
        }

        Assert.Equal(1, durableCalls);
    }

    // A structural guard alone does not exercise the source method, so Stryker's
    // coverage-based selector may not run it against a mutation of that method.
    // Bind each compiled-IL assertion to an actual, nonprivileged journal operation.
    private static void ExerciseSyntheticJournal()
    {
        string directory = Directory.CreateTempSubdirectory("Hardening-Journal-IL-Witness-").FullName;
        byte[] journalKey = RandomNumberGenerator.GetBytes(32);
        byte[] policyKey = RandomNumberGenerator.GetBytes(32);
        byte[] originalBytes = [80, 82, 101, 103, 1, 0, 0, 0];
        try
        {
            var catalog = Catalog.LoadEmbedded();
            var controls = catalog.Where(entry =>
                string.Equals(entry.Kind, "Registry", StringComparison.Ordinal) &&
                string.Equals(entry.Scope, "Computer", StringComparison.Ordinal)).Take(2).ToArray();
            Assert.Equal(2, controls.Length);
            var rehearsal = RegistryPolTransactionRehearsal.Create(
                originalBytes, controls, "Computer", Guid.NewGuid());
            using (var store = new JournalFileStore(directory))
            {
                var initial = rehearsal.CapturedJournal;
                var initialAnchor = store.InitializeAnchored(initial, journalKey);
                var receipt = store.StoreOriginalSnapshot(
                    originalBytes, initialAnchor, journalKey, policyKey, catalog);
                byte[] reopened = store.LoadOriginalSnapshot(
                    initialAnchor, receipt, journalKey, policyKey, catalog);
                try
                {
                    Assert.Equal(originalBytes, reopened);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(reopened);
                }

                VerifySemanticMismatchAndErase(store, directory, initial, initialAnchor, receipt, journalKey, policyKey, catalog);

                var step = initial.Steps[0];
                var next = initial.RecordIntent(step.Id, step.BeforeDigest);
                var accepted = store.AdvanceWithVerifiedOriginal(
                    next, initialAnchor, receipt, journalKey, policyKey, catalog);
                Assert.Equal(2UL, accepted.Generation);
                Assert.True(store.LoadAnchored(accepted, journalKey, catalog).RequiresReconciliation);
            }

            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(journalKey);
            CryptographicOperations.ZeroMemory(policyKey);
            CryptographicOperations.ZeroMemory(originalBytes);
            Directory.Delete(directory, recursive: true);
        }
    }

    private static void VerifySemanticMismatchAndErase(
        JournalFileStore store,
        string directory,
        RecoveryJournal initial,
        JournalAnchor initialAnchor,
        OriginalPolicySnapshotAnchor receipt,
        byte[] journalKey,
        byte[] policyKey,
        IReadOnlyList<CatalogEntry> catalog)
    {
        // Authenticated but semantically mismatched baseline proves that the
        // decrypted original's failure path executes its mandatory erasure.
        // Preserve and restore the exact synthetic journal bytes afterward.
        string journalPath = Path.Combine(directory, "journal.bin");
        byte[] baselineJournalBytes = File.ReadAllBytes(journalPath);
        byte[] forgedJournalBytes = [];
        try
        {
            var alteredSteps = initial.Steps.Select(step =>
                step with { BeforeDigest = new string('A', 64) }).ToArray();
            var altered = RecoveryJournal.Capture(
                initial.OperationId, Catalog.ExpectedHash, alteredSteps, catalog);
            forgedJournalBytes = AuthenticatedJournal.Seal(altered, 1, journalKey);
            File.WriteAllBytes(journalPath, forgedJournalBytes);
            var forgedAnchor = new JournalAnchor(
                initial.OperationId,
                1,
                Convert.ToHexString(SHA256.HashData(forgedJournalBytes)));
            var error = Assert.Throws<InvalidDataException>(() =>
                store.LoadOriginalSnapshot(
                    forgedAnchor, receipt, journalKey, policyKey, catalog));
            Assert.Equal(
                "Original bytes do not match the captured journal baseline.",
                error.Message);
        }
        finally
        {
            File.WriteAllBytes(journalPath, baselineJournalBytes);
            CryptographicOperations.ZeroMemory(baselineJournalBytes);
            CryptographicOperations.ZeroMemory(forgedJournalBytes);
        }
    }

    private static int OperandSize(OperandType operand, byte[] il, int position) => operand switch
    {
        OperandType.InlineNone => 0,
        OperandType.ShortInlineI or OperandType.ShortInlineBrTarget or OperandType.ShortInlineVar => 1,
        OperandType.InlineVar => 2,
        OperandType.InlineI or OperandType.InlineBrTarget or OperandType.InlineField or
            OperandType.InlineType or OperandType.InlineTok or OperandType.InlineSig or
            OperandType.InlineMethod or OperandType.InlineString or OperandType.ShortInlineR => 4,
        OperandType.InlineI8 or OperandType.InlineR => 8,
        OperandType.InlineSwitch => checked(4 + (4 * BitConverter.ToInt32(il, position))),
        _ => throw new InvalidDataException("Unexpected IL operand form."),
    };
}
