// <copyright file="AclAssessment.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security.AccessControl;
using System.Security.Principal;

/// <summary>Represents an access-control inspection outcome.</summary>
/// <param name="Accepted">Whether the inspected access-control information meets the assessment criteria.</param>
/// <param name="Reason">The reason reported by the assessment.</param>
public sealed record AclAssessment(bool Accepted, string Reason);
