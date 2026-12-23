// <copyright file="MicrosoftGpoSecurityInfCandidate.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using Microsoft.VisualBasic.FileIO;

/// <summary>One official Microsoft GPO security INF source setting; never permission to write Windows policy.</summary>
/// <param name="Section">Original source section.</param>
/// <param name="Name">Source policy name or service identity.</param>
/// <param name="Value">Raw source assignment or service tuple value.</param>
/// <param name="RecordKind">Assignment or unsupported service tuple.</param>
/// <param name="LocalId">Tentative admitted 342-control ID, if any.</param>
/// <param name="Disposition">Non-authorizing comparison with the original catalog.</param>
public sealed record MicrosoftGpoSecurityInfCandidate(
    string Section, string Name, string Value, string RecordKind, string? LocalId, string Disposition);
