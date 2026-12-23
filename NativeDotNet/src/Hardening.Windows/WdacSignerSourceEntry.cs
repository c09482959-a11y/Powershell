// <copyright file="WdacSignerSourceEntry.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

/// <summary>One copied signer-definition XML ID, not a validated certificate or trusted policy signer.</summary>
/// <param name="SourceId">Copied source-only SourceId value; not effective Windows policy or deployment authority.</param>
public sealed record WdacSignerSourceEntry(string SourceId);
