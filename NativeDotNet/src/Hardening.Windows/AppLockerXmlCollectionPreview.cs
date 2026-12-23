// <copyright file="AppLockerXmlCollectionPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Xml;
using System.Xml.Linq;

/// <summary>One untrusted AppLocker XML rule collection, not an installed/effective policy.</summary>
/// <param name="Type">Original source collection type.</param>
/// <param name="RequestedMode">Mode requested in copied XML, not the applied policy.</param>
/// <param name="AllowRuleCount">Source Allow rule count.</param>
/// <param name="DenyRuleCount">Source Deny rule count.</param>
/// <param name="UnreviewedExtensions">Opaque source extension containers requiring separate review.</param>
public sealed record AppLockerXmlCollectionPreview(
    string Type, string RequestedMode, int AllowRuleCount, int DenyRuleCount, int UnreviewedExtensions);
