// <copyright file="RegistryPrior.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Xml;
using System.Xml.Linq;
using Hardening.Domain;

/// <summary>Represents inspected prior registry policy and live snapshot information.</summary>
/// <param name="Id">The catalog entry identifier.</param>
/// <param name="HadPolicy">Whether the prior record indicates a configured policy.</param>
/// <param name="PolicyValue">The recorded policy value text.</param>
/// <param name="HasLiveSnapshot">Whether a live snapshot was recorded.</param>
/// <param name="Snapshot">The decoded snapshot, if available.</param>
/// <param name="PolicyEncodingInspected">Whether the recorded policy encoding was inspected.</param>
public sealed record RegistryPrior(string Id, bool HadPolicy, string PolicyValue, bool HasLiveSnapshot, RegistrySnapshotValue? Snapshot = null, bool PolicyEncodingInspected = false);
