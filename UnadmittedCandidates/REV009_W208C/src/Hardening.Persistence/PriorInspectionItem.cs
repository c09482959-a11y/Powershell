// <copyright file="PriorInspectionItem.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Security.Cryptography;
using Hardening.Domain;

/// <summary>Records the inspection outcome for one catalog entry.</summary>
/// <param name="Id">The catalog entry identifier.</param>
/// <param name="Inspected">Whether prior data was inspected.</param>
/// <param name="Reason">The reported inspection reason.</param>
public sealed record PriorInspectionItem(string Id, bool Inspected, string Reason);
