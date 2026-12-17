// <copyright file="LocalPolicyReader.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.Frozen;

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Hardening.Domain;

/// <summary>Provides read-only observations of local registry policy data.</summary>
public sealed class LocalPolicyReader
{
    private static readonly FrozenDictionary<string, CatalogEntry> AdmittedRegistryById =
        Catalog.LoadEmbedded()
            .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal))
            .ToFrozenDictionary(row => row.Id, StringComparer.Ordinal);

    private readonly RegistryPolicy? machine;
    private readonly RegistryPolicy? user;
    private readonly string machineError;
    private readonly string userError;

    /// <summary>Initializes a new instance of the <see cref="LocalPolicyReader"/> class by reading machine and user policy data.</summary>
    public LocalPolicyReader()
    {
        (this.machine, this.machineError) = Read("Machine");
        (this.user, this.userError) = Read("User");
    }

    private static (RegistryPolicy?, string) Read(string scope)
    {
        try
        {
            var path = Path.Combine(Environment.SystemDirectory, "GroupPolicy", scope, "Registry.pol");
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > 16 * 1024 * 1024)
            {
                throw new InvalidDataException("Oversized policy file.");
            }

            var bytes = new byte[checked((int)stream.Length)];
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1)
            {
                throw new InvalidDataException("Policy changed during read.");
            }

            return (RegistryPolicy.Parse(bytes), string.Empty);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or DecoderFallbackException or InvalidDataException)
        { return (null, ex.Message); }
    }

    /// <summary>Observes the recorded local policy value for a registry catalog entry.</summary>
    /// <param name="row">The catalog entry to observe.</param>
    /// <returns>The policy observation or an unknown result when unavailable.</returns>
    public PolicyObservation Observe(CatalogEntry row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (!string.Equals(row.Kind, "Registry", StringComparison.Ordinal))
        {
            return new("Unknown — reader not implemented", Known: false);
        }

        if (row.Scope is not ("Computer" or "User"))
        {
            return new(Display: "Unknown - unsupported local policy scope", Known: false);
        }

        if (string.IsNullOrEmpty(row.Id) || !AdmittedRegistryById.TryGetValue(row.Id, out var admitted) || !Equals(row, admitted))
        {
            return new("Unknown - unadmitted registry control", Known: false);
        }

        var policy = string.Equals(row.Scope, "Computer", StringComparison.Ordinal) ? this.machine : this.user;
        return policy?.Observe(row.Key, row.Name) ?? new("Unknown — " + (string.Equals(row.Scope, "Computer", StringComparison.Ordinal) ? this.machineError : this.userError), Known: false);
    }
}
