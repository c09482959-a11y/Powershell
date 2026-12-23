// <copyright file="RuleArticle.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Represents an offline help article bound to a catalog control.</summary>
/// <param name="Id">The catalog identifier.</param>
/// <param name="Description">The short selection description.</param>
/// <param name="Article">The detailed help text.</param>
/// <param name="Source">The supporting source URL.</param>
/// <param name="ReviewStatus">The recorded semantic review disposition.</param>
/// <param name="ContentSha256">The digest binding article fields to the catalog.</param>
public sealed record RuleArticle(string Id, string Description, string Article, string Source, string ReviewStatus, string ContentSha256);
