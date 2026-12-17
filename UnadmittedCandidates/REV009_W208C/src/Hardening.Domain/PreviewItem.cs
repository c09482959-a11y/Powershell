// <copyright file="PreviewItem.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Represents a read-only preview row.</summary>
/// <param name="Id">The catalog identifier.</param>
/// <param name="Label">The display name.</param>
/// <param name="Desired">The catalog comparison target.</param>
/// <param name="Current">The reported current policy or an observation placeholder.</param>
/// <param name="Status">The comparison status, not proof of enforcement.</param>
public sealed record PreviewItem(string Id, string Label, string Desired, string Current, string Status);
