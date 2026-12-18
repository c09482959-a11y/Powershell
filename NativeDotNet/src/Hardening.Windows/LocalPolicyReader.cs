// <copyright file="LocalPolicyReader.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.Frozen;
using System.Text;
using Hardening.Domain;

/// <summary>Provides read-only observations of local registry policy data.</summary>
public sealed class LocalPolicyReader
{
    private static readonly FrozenDictionary<string, CatalogEntry> AdmittedRegistryById =
        Catalog.LoadEmbedded()
            .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal))
            .ToFrozenDictionary(row => row.Id, StringComparer.Ordinal);

    private readonly RegistryPolicy? _machine;
    private readonly RegistryPolicy? _user;
    private readonly string _machineError;
    private readonly string _userError;

    /// <summary>Initializes a new instance of the <see cref="LocalPolicyReader"/> class by reading machine and user policy data.</summary>
    public LocalPolicyReader()
    {
        (this._machine, this._machineError) = Read("Machine");
        (this._user, this._userError) = Read("User");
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

        var policy = string.Equals(row.Scope, "Computer", StringComparison.Ordinal) ? this._machine : this._user;
        return policy?.Observe(row.Key, row.Name) ?? new("Unknown — " + (string.Equals(row.Scope, "Computer", StringComparison.Ordinal) ? this._machineError : this._userError), Known: false);
    }

    private static (RegistryPolicy? Policy, string Error) Read(string scope)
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
        {
            return (null, ex.Message);
        }
    }
}
