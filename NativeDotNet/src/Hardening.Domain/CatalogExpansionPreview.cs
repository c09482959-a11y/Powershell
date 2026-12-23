// <copyright file="CatalogExpansionPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>
/// Read-only evidence from an additive catalog candidate. It never grants policy
/// selection, Windows-default reset or privileged mutation authority.
/// </summary>
public sealed class CatalogExpansionPreview
{
    /// <summary>Initializes a new instance of the <see cref="CatalogExpansionPreview"/> class.</summary>
    /// <param name="candidateSha256">Digest of the exact untrusted candidate bytes.</param>
    /// <param name="pending">Unadmitted additional records.</param>
    internal CatalogExpansionPreview(string candidateSha256, CatalogEntry[] pending)
    {
        this.CandidateSha256 = candidateSha256;
        this.PendingEntries = Array.AsReadOnly(pending);
        this.CanApply = false;
        this.CanReset = false;
    }

    /// <summary>Gets the hash of the exact submitted untrusted candidate bytes.</summary>
    public string CandidateSha256 { get; }

    /// <summary>Gets candidate records not admitted to the protected embedded catalog.</summary>
    public IReadOnlyList<CatalogEntry> PendingEntries { get; }

    /// <summary>Gets a value indicating whether applying policy is authorized; always false.</summary>
    public bool CanApply { get; }

    /// <summary>Gets a value indicating whether reset authority is granted; always false.</summary>
    public bool CanReset { get; }
}
