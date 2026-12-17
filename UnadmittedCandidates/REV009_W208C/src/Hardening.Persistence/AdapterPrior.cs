// <copyright file="AdapterPrior.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Xml;
using System.Xml.Linq;
using Hardening.Domain;

/// <summary>Represents an adapter identifier and its recorded option in an inspected prior fixture.</summary>
/// <param name="Id">The adapter identifier.</param>
/// <param name="Option">The recorded numeric adapter option.</param>
public sealed record AdapterPrior(Guid Id, uint Option);
