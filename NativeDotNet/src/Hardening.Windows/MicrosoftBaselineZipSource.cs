// <copyright file="MicrosoftBaselineZipSource.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

/// <summary>One original Microsoft ZIP GPO source file and its non-authorizing parser evidence.</summary>
/// <param name="ArchiveMember">The copied, non-authorizing ArchiveMember source value; does not establish effective Windows policy.</param>
/// <param name="GpoId">The copied, non-authorizing GpoId source value; does not establish effective Windows policy.</param>
/// <param name="Scope">The copied, non-authorizing Scope source value; does not establish effective Windows policy.</param>
/// <param name="Format">The copied, non-authorizing Format source value; does not establish effective Windows policy.</param>
/// <param name="Sha256">The copied, non-authorizing Sha256 source value; does not establish effective Windows policy.</param>
/// <param name="SourceBytes">The copied, non-authorizing SourceBytes source value; does not establish effective Windows policy.</param>
/// <param name="ParsedRecords">The copied, non-authorizing ParsedRecords source value; does not establish effective Windows policy.</param>
/// <param name="Disposition">The copied, non-authorizing Disposition source value; does not establish effective Windows policy.</param>
public sealed record MicrosoftBaselineZipSource(
    string ArchiveMember,
    string GpoId,
    string Scope,
    string Format,
    string Sha256,
    int SourceBytes,
    int ParsedRecords,
    string Disposition);
