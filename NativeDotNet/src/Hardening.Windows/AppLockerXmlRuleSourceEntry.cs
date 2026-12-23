// <copyright file="AppLockerXmlRuleSourceEntry.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Xml;
using System.Xml.Linq;

/// <summary>One identified copied AppLocker rule, not an effective or deployable host rule.</summary>
/// <param name="CollectionType">Original copied policy rule collection category.</param>
/// <param name="RuleKind">Original copied source rule XML element kind.</param>
/// <param name="RuleId">Normalized copied source rule GUID, not an authenticated trust identity.</param>
/// <param name="RequestedAction">Source-requested Allow or Deny, never an actual host action.</param>
public sealed record AppLockerXmlRuleSourceEntry(
    string CollectionType, string RuleKind, string RuleId, string RequestedAction);
