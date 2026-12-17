// <copyright file="HandleFileEvidence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Represents file identity, size, link count and access-control evidence obtained from a handle.</summary>
/// <param name="Volume">The reported volume identifier.</param>
/// <param name="FileIndex">The reported file index.</param>
/// <param name="Links">The reported number of links.</param>
/// <param name="Length">The reported file length in bytes.</param>
/// <param name="Acl">The access-control assessment.</param>
public sealed record HandleFileEvidence(uint Volume, ulong FileIndex, uint Links, ulong Length, AclAssessment Acl);
