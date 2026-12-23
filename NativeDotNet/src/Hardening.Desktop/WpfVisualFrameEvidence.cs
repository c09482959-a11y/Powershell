// <copyright file="WpfVisualFrameEvidence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

/// <summary>One synthetic native WPF rendered screenshot; not a real monitor/DPI capture.</summary>
/// <param name="Theme">The Theme argument supplied to WpfVisualFrameEvidence for bounded native qualification.</param>
/// <param name="Page">The Page argument supplied to WpfVisualFrameEvidence for bounded native qualification.</param>
/// <param name="FileName">The FileName argument supplied to WpfVisualFrameEvidence for bounded native qualification.</param>
/// <param name="Sha256">The Sha256 argument supplied to WpfVisualFrameEvidence for bounded native qualification.</param>
/// <param name="Bytes">The Bytes argument supplied to WpfVisualFrameEvidence for bounded native qualification.</param>
/// <param name="Width">The Width argument supplied to WpfVisualFrameEvidence for bounded native qualification.</param>
/// <param name="Height">The Height argument supplied to WpfVisualFrameEvidence for bounded native qualification.</param>
internal sealed record WpfVisualFrameEvidence(
    int Theme, int Page, string FileName, string Sha256, int Bytes, int Width, int Height);
