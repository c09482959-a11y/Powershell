// <copyright file="JournalStateMachineOracleContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Independent finite-state reference for the immutable engineering journal transitions.</summary>
public sealed class JournalStateMachineOracleContracts
{
    private const string Prior = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Desired = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    private const string Other = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

    /// <summary>Checks real journal operations against a separate transition oracle, including replay and wrong-state actions.</summary>
    /// <param name="seed">Deterministic adversarial action sequence identity.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(17)]
    [InlineData(53)]
    [InlineData(97)]
    [InlineData(197)]
    [InlineData(257)]
    [InlineData(353)]
    [InlineData(457)]
    [InlineData(541)]
    [InlineData(631)]
    [InlineData(719)]
    [InlineData(811)]
    public void StatefulRecoveryJournalTransitionsMatchIndependentModel(int seed)
    {
        var catalog = Catalog.LoadEmbedded();
        var rows = catalog.Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal)).Take(3).ToArray();
        Assert.Equal(3, rows.Length);
        var initial = RecoveryJournal.Capture(
            Guid.Parse("11111111-1111-4111-8111-111111111111"),
            Catalog.ExpectedHash,
            rows.Select(row => new CapturedStep(row.Id, Prior, Desired, StepPhase.Captured)),
            catalog);

        string[] ids = rows.Select(row => row.Id).ToArray();
        RecoveryJournal actual = initial;
        int[] model = [0, 0, 0];
        bool modelCommitted = false;
        uint random = unchecked((uint)seed);
        for (int operation = 0; operation < 96; operation++)
        {
            int action = (int)(Next(ref random) % 7);
            int index = (int)(Next(ref random) % 3);
            PerformRandomizedAction(initial, ids, model, ref actual, ref modelCommitted, action, index);
        }

        // Deterministically drive every randomized prefix to a legal committed terminal state.
        for (int i = 0; i < model.Length; i++)
        {
            if (model[i] == 0)
            {
                actual = actual.RecordIntent(ids[i], Prior);
                model[i] = 1;
            }

            if (model[i] == 1)
            {
                actual = actual.RecordVerification(ids[i], Desired);
                model[i] = 2;
            }
        }

        if (!modelCommitted)
        {
            actual = actual.Commit();
            modelCommitted = true;
        }

        VerifyOracleState(actual, initial, ids, PredictExpectedJournalState(model, modelCommitted));
        Assert.Throws<InvalidOperationException>(() => actual.Commit());
        Assert.Throws<InvalidOperationException>(() => actual.RecordIntent(ids[0], Prior));
        Assert.Throws<InvalidOperationException>(() => actual.RecordVerification(ids[0], Desired));
    }

    private static void PerformRandomizedAction(
        RecoveryJournal initial,
        string[] ids,
        int[] model,
        ref RecoveryJournal actual,
        ref bool modelCommitted,
        int action,
        int index)
    {
        bool shouldSucceed = action switch
        {
            0 => !modelCommitted && index == Array.FindIndex(model, x => x != 2) && model[index] == 0,
            1 => !modelCommitted && model[index] == 1,
            2 => !modelCommitted && model.All(x => x == 2),
            _ => false,
        };
        RecoveryJournal? result = null;
        Exception? error = null;
        try
        {
            result = action switch
            {
                0 => actual.RecordIntent(ids[index], Prior),
                1 => actual.RecordVerification(ids[index], Desired),
                2 => actual.Commit(),
                3 => actual.RecordIntent("UNKNOWN", Prior),
                4 => actual.RecordIntent(ids[index], Other),
                5 => actual.RecordVerification(ids[index], Other),
                6 => actual.RecordVerification("UNKNOWN", Desired),
                _ => throw new InvalidOperationException("Unknown oracle action."),
            };
        }
        catch (InvalidOperationException exception)
        {
            error = exception;
        }

        if (shouldSucceed)
        {
            Assert.Null(error);
            Assert.NotNull(result);
            Assert.NotSame(actual, result);
            if (action == 0)
            {
                model[index] = 1;
            }
            else if (action == 1)
            {
                model[index] = 2;
            }
            else
            {
                modelCommitted = true;
            }

            actual = result;
        }
        else
        {
            Assert.IsType<InvalidOperationException>(error);
            Assert.Null(result);
        }

        VerifyOracleState(actual, initial, ids, PredictExpectedJournalState(model, modelCommitted));
    }

    // Derive an immutable independent oracle snapshot before comparing the
    // production journal; this method never reads the system under test.
    private static (bool Committed, bool RequiresReconciliation, StepPhase[] Phases)
        PredictExpectedJournalState(int[] model, bool modelCommitted)
    {
        var phases = model.Select(state => state switch
        {
            0 => StepPhase.Captured,
            1 => StepPhase.IntentRecorded,
            2 => StepPhase.Verified,
            _ => throw new InvalidOperationException("Invalid model state."),
        }).ToArray();
        if (modelCommitted && phases.Any(phase => phase != StepPhase.Verified))
        {
            throw new InvalidOperationException("Model cannot commit before all steps are verified.");
        }

        return (modelCommitted, !modelCommitted && phases.Any(phase => phase != StepPhase.Captured), phases);
    }

    private static void VerifyOracleState(
        RecoveryJournal current,
        RecoveryJournal initial,
        string[] ids,
        (bool Committed, bool RequiresReconciliation, StepPhase[] Phases) expected)
    {
        Assert.Equal(initial.OperationId, current.OperationId);
        Assert.Equal(initial.CatalogHash, current.CatalogHash);
        Assert.Equal(expected.Committed, current.Committed);
        Assert.Equal(expected.RequiresReconciliation, current.RequiresReconciliation);
        Assert.Equal(ids.Length, current.Steps.Count);
        Assert.Equal(expected.Phases.Length, current.Steps.Count);
        for (int i = 0; i < ids.Length; i++)
        {
            Assert.Equal(ids[i], current.Steps[i].Id);
            Assert.Equal(Prior, current.Steps[i].BeforeDigest);
            Assert.Equal(Desired, current.Steps[i].DesiredDigest);
            Assert.Equal(expected.Phases[i], current.Steps[i].Phase);
            Assert.Equal(StepPhase.Captured, initial.Steps[i].Phase);
        }

        Assert.False(initial.Committed);
        Assert.False(initial.RequiresReconciliation);
    }

    private static uint Next(ref uint seed)
    {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        return seed;
    }
}
