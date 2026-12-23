// <copyright file="WdacFileRuleSourceEntry.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

/// <summary>A source-only WDAC file rule, without signer applicability or effective policy authority.</summary>
/// <param name="Kind">Source Allow, Deny or FileAttrib XML element.</param>
/// <param name="SourceId">Original copied XML ID, not independently authenticated.</param>
public sealed record WdacFileRuleSourceEntry(string Kind, string SourceId)
{
    /// <summary>Gets or initializes SourceXmlSha256; SHA256 of a copied rule XML serialization with only its ID case normalized; not semantic equivalence.</summary>
    public string SourceXmlSha256 { get; init; } = string.Empty;
}
