// <copyright file="WdacSignerSourceReference.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

/// <summary>A copied SignerId reference occurrence; its target is only textually present, not trusted.</summary>
/// <param name="SourceElementName">Copied source-only SourceElementName value; not effective Windows policy or deployment authority.</param>
/// <param name="SignerSourceId">Copied source-only SignerSourceId value; not effective Windows policy or deployment authority.</param>
/// <param name="HasCopiedDefinition">Copied source-only HasCopiedDefinition value; not effective Windows policy or deployment authority.</param>
public sealed record WdacSignerSourceReference(
    string SourceElementName, string SignerSourceId, bool HasCopiedDefinition);
