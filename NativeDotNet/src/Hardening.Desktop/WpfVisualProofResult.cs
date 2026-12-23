// <copyright file="WpfVisualProofResult.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Collections.Generic;

/// <summary>Forty compiled WPF render receipts, not physical display accessibility acceptance.</summary>
/// <param name="Frames">The Frames argument supplied to WpfVisualProofResult for bounded native qualification.</param>
/// <param name="ExportRoot">The ExportRoot argument supplied to WpfVisualProofResult for bounded native qualification.</param>
internal sealed record WpfVisualProofResult(
    IReadOnlyList<WpfVisualFrameEvidence> Frames, string? ExportRoot);
