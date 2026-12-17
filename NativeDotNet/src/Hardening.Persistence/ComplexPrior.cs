// <copyright file="ComplexPrior.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Xml;
using System.Xml.Linq;
using Hardening.Domain;

/// <summary>Represents inspected complex prior data associated with a catalog entry.</summary>
/// <param name="Id">The catalog entry identifier.</param>
/// <param name="Prior">The recorded prior text.</param>
/// <param name="Adapters">The decoded adapter entries, if present.</param>
/// <param name="Marker">The decoded marker text, if present.</param>
public sealed record ComplexPrior(string Id, string Prior, IReadOnlyList<AdapterPrior>? Adapters = null, string? Marker = null);
