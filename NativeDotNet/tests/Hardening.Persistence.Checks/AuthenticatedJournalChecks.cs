// <copyright file="AuthenticatedJournalChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Security.Cryptography;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for authenticated journal fixture integrity and operation identity.</summary>
internal static class AuthenticatedJournalChecks
{
    /// <summary>Executes the checks for authenticated journal fixture integrity and operation identity.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        var catalog = Catalog.LoadEmbedded(); int count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        void Reject(Action action, string label)
        {
            try
            {
                action();
            }
            catch (Exception ex) when (ex is InvalidDataException or ArgumentException)
            {
                Check(ok: true, label);
                return;
            }

            throw new InvalidOperationException("Accepted " + label);
        }

        var a = new string('a', 64); var b = new string('b', 64);
        var j = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, new[] { new CapturedStep("R001", a, b, StepPhase.Captured) }, catalog).RecordIntent("R001", a);
        var key = RandomNumberGenerator.GetBytes(32);
        var wrong = RandomNumberGenerator.GetBytes(32);
        try
        {
            var bytes = AuthenticatedJournal.Seal(j, 1, key);
            RecoveryJournal Open(byte[] data) => AuthenticatedJournal.Open(data, j.OperationId, 1, key, catalog);
            Check(Open(bytes).RequiresReconciliation, "authenticated interrupted intent");
            Check(Open(bytes).OperationId == j.OperationId, "authenticated operation identity");
            foreach (var index in new[] { 0, 4, 20, 28, 32, bytes.Length - 1 })
            {
                var changed = (byte[])bytes.Clone(); changed[index] ^= 1;
                Reject(() => Open(changed), "tampered envelope byte " + index.ToString(System.Globalization.CultureInfo.CurrentCulture));
            }

            Reject(() => AuthenticatedJournal.Open(bytes, j.OperationId, 1, wrong, catalog), "wrong key");
            Reject(() => AuthenticatedJournal.Open(bytes, Guid.NewGuid(), 1, key, catalog), "wrong operation");
            Reject(() => AuthenticatedJournal.Open(bytes, j.OperationId, 2, key, catalog), "stale generation");
            Reject(() => AuthenticatedJournal.Seal(j, 0, key), "zero generation");
            Reject(() => AuthenticatedJournal.Seal(j, 1, new byte[16]), "short key");
            Reject(() => Open(bytes[..^1]), "truncated envelope");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(wrong);
        }

        return count;
    }
}