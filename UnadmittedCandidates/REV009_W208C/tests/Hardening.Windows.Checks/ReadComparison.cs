// <copyright file="ReadComparison.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using System.Text.Json;
using Hardening.Domain;
using Hardening.Windows;

/// <summary>Contains checks for read-only native observation reporting for catalog controls.</summary>
internal static class ReadComparison
{
    /// <summary>Reports native read-only observations for security catalog entries.</summary>
    public static void RunSecurity()
    {
        var rows = Catalog.LoadEmbedded().Where(r => string.Equals(r.Kind, "Security", StringComparison.Ordinal)).Select(r => new { r.Id, Observation = SecurityPolicyReader.Observe(r) }).ToArray();
        Console.WriteLine(JsonSerializer.Serialize(rows));
    }

    /// <summary>Reports read-only local policy observations for registry catalog entries.</summary>
    public static void Run()
    {
        var policy = new LocalPolicyReader();
        var rows = Catalog.LoadEmbedded().Where(r => string.Equals(r.Kind, "Registry", StringComparison.Ordinal)).Select(r => new { r.Id, Observation = policy.Observe(r) }).ToArray();
        Console.WriteLine(JsonSerializer.Serialize(rows));
    }
}