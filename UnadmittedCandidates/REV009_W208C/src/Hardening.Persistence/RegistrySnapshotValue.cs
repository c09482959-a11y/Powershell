// <copyright file="RegistrySnapshotValue.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Globalization;
using System.Text;
using System.Xml.Linq;

// Inspection representation; never used as authority to restore a machine.

/// <summary>Represents an inspected registry snapshot value without granting restoration authority.</summary>
/// <param name="Exists">Whether the snapshot indicates a value existed.</param>
/// <param name="Kind">The recorded value kind, if available.</param>
/// <param name="Value">The decoded scalar value text, if available.</param>
/// <param name="Items">The decoded sequence items, if available.</param>
public sealed record RegistrySnapshotValue(bool Exists, string? Kind, string? Value, IReadOnlyList<string>? Items = null);
