// <copyright file="JournalAnchor.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Security.Cryptography;
using Hardening.Domain;

// The anchor must originate from an independently protected source.
// This contract deliberately cannot establish its own trust from a journal.

/// <summary>Represents an independently supplied journal anchor; this record does not establish its own trust.</summary>
/// <param name="OperationId">The operation identifier.</param>
/// <param name="Generation">The expected journal generation.</param>
/// <param name="EnvelopeSha256">The expected envelope digest.</param>
public sealed record JournalAnchor(Guid OperationId, ulong Generation, string EnvelopeSha256);
