// <copyright file="WdacRuleOptionSourceEntry.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

/// <summary>One copied Rules/Rule/Option string, not an authenticated or effective policy setting.</summary>
/// <param name="CopiedText">Copied source-only CopiedText value; not effective Windows policy or deployment authority.</param>
/// <param name="SourceOrdinal">Copied source-only SourceOrdinal value; not effective Windows policy or deployment authority.</param>
/// <param name="DuplicateInCopiedSource">Copied source-only DuplicateInCopiedSource value; not effective Windows policy or deployment authority.</param>
public sealed record WdacRuleOptionSourceEntry(
    string CopiedText, int SourceOrdinal, bool DuplicateInCopiedSource);
