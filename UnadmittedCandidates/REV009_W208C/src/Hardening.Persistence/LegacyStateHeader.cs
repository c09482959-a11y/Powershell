// <copyright file="LegacyStateHeader.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Xml;
using System.Xml.Linq;
using Hardening.Domain;

// Inspection only. No executable object deserialization or restoration authority.

/// <summary>Represents inspected legacy state header data without granting restoration authority.</summary>
/// <param name="Schema">The inspected schema version.</param>
/// <param name="CatalogHash">The recorded catalog hash.</param>
/// <param name="Pending">The recorded pending indicator.</param>
/// <param name="Preset">The recorded preset name.</param>
/// <param name="Mode">The recorded selection mode.</param>
/// <param name="DesiredCount">The number of desired entries.</param>
/// <param name="ManagedCount">The number of managed entries.</param>
/// <param name="DesiredIds">The inspected desired entry identifiers.</param>
/// <param name="ManagedIds">The inspected managed entry identifiers.</param>
public sealed record LegacyStateHeader(int Schema, string CatalogHash, bool Pending, string Preset, string Mode, int DesiredCount, int ManagedCount, IReadOnlyList<string> DesiredIds, IReadOnlyList<string> ManagedIds);
