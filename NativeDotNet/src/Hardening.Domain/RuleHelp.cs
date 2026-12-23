// <copyright file="RuleHelp.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>Provides digest-checked offline help indexed by exact catalog identifier.</summary>
public sealed class RuleHelp
{
    private static readonly JsonSerializerOptions Options = new() { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true };
    private readonly FrozenDictionary<string, RuleArticle> articles;

    private RuleHelp(FrozenDictionary<string, RuleArticle> articles, string guide)
    {
        this.articles = articles;
        this.Guide = guide;
    }

    /// <summary>Gets the embedded offline user guide.</summary>
    public string Guide { get; }

    /// <summary>Gets the number of validated help articles.</summary>
    public int Count => this.articles.Count;

    /// <summary>Reads and verifies the embedded help and guide resources.</summary>
    /// <returns>The validated offline help collection.</returns>
    public static RuleHelp LoadEmbedded()
    {
        var bytes = ReadResource("Hardening.RuleHelp.json", "8e7110df5ea89cebcc9de0ce5c23ee83d17b370a93ef5a5dd2689d9131c4a255");
        var guide = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(ReadResource("Hardening.Guide.txt", "f63977df168a376cc3ddd96001bc16025f6a69d6b73800719048a0b0ed9a0ada"));
        return Parse(bytes, guide, Catalog.LoadEmbedded());
    }

    /// <summary>Validates article schema, identities, source URI shape and content digests against a catalog.</summary>
    /// <param name="bytes">The candidate help JSON bytes.</param>
    /// <param name="guide">The nonempty offline guide text.</param>
    /// <param name="catalog">The reference catalog population.</param>
    /// <returns>The validated immutable article lookup.</returns>
    public static RuleHelp Parse(ReadOnlyMemory<byte> bytes, string guide, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(guide);
        ArgumentNullException.ThrowIfNull(catalog);
        if (bytes.Length > 4_000_000 || string.IsNullOrWhiteSpace(guide))
        {
            throw new InvalidDataException("Invalid help size.");
        }

        // The caller's catalog is untrusted. Bind help to a bounded, value-exact
        // snapshot of the embedded original catalog before inspecting any article IDs.
        var admitted = ValidateAdmittedCatalog(catalog);
        using var json = JsonDocument.Parse(bytes);
        if (json.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("Invalid help document.");
        }

        Unique(json.RootElement);
        if (json.RootElement.EnumerateObject().Take(4).Count() != 3 ||
            !json.RootElement.TryGetProperty("Schema", out var schema) || !schema.TryGetInt32(out int version) || version != 2 ||
            !json.RootElement.TryGetProperty("CatalogSha256", out var hash) || !string.Equals(hash.GetString(), Catalog.ExpectedHash, StringComparison.Ordinal) ||
            !json.RootElement.TryGetProperty("Articles", out var entries) || entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() != admitted.Count)
        {
            throw new InvalidDataException("Help catalog mismatch.");
        }

        foreach (var row in entries.EnumerateArray())
        {
            if (row.ValueKind != JsonValueKind.Object || row.EnumerateObject().Take(7).Count() != 6)
            {
                throw new InvalidDataException("Invalid article shape.");
            }

            Unique(row);
        }

        var decodedArticles = entries.Deserialize<RuleArticle[]>(Options) ?? throw new InvalidDataException("Invalid help articles.");
        var ids = admitted.Select(r => r.Id).ToHashSet(StringComparer.Ordinal);
        var descriptions = new HashSet<string>(StringComparer.Ordinal);
        var map = new Dictionary<string, RuleArticle>(StringComparer.Ordinal);
        foreach (var row in decodedArticles)
        {
            if (!ids.Contains(row.Id) || string.IsNullOrWhiteSpace(row.Description) || row.Article.Length <= row.Description.Length ||
                !descriptions.Add(row.Description) || !Uri.TryCreate(row.Source, UriKind.Absolute, out var source) || !string.Equals(source.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(row.ReviewStatus) || !map.TryAdd(row.Id, row))
            {
                throw new InvalidDataException("Invalid help article.");
            }

            var digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Catalog.ExpectedHash + "\n" + row.Id + "\n" + row.Description + "\n" + row.Article + "\n" + row.Source + "\n" + row.ReviewStatus)));
            if (!string.Equals(digest, row.ContentSha256, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Help article digest mismatch.");
            }
        }

        return new RuleHelp(map.ToFrozenDictionary(StringComparer.Ordinal), guide);
    }

    /// <summary>Looks up an exact case-sensitive catalog identifier.</summary>
    /// <param name="id">The identifier to look up, or null for no selection.</param>
    /// <returns>The matching article, or null when none exists.</returns>
    public RuleArticle? Find(string? id) => id is not null && this.articles.TryGetValue(id, out var article) ? article : null;

    private static IReadOnlyList<CatalogEntry> ValidateAdmittedCatalog(IReadOnlyList<CatalogEntry> catalog)
    {
        var admitted = Catalog.LoadEmbedded();
        const string rejection = "Help catalog mismatch.";
        try
        {
            if (catalog.Count != admitted.Count)
            {
                throw new InvalidDataException(rejection);
            }

            int position = 0;
            foreach (CatalogEntry row in catalog)
            {
                if (position >= admitted.Count || !Equals(row, admitted[position]))
                {
                    throw new InvalidDataException(rejection);
                }

                position++;
            }

            if (position != admitted.Count || catalog.Count != admitted.Count)
            {
                throw new InvalidDataException(rejection);
            }
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            throw new InvalidDataException(rejection, error);
        }

        return admitted;
    }

    private static byte[] ReadResource(string name, string expected)
    {
        using var stream = typeof(RuleHelp).Assembly.GetManifestResourceStream(name) ?? throw new InvalidDataException("Help resource missing.");
        if (stream.Length > 4_000_000)
        {
            throw new InvalidDataException("Help resource too large.");
        }

        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        var bytes = memory.ToArray();
        if (!Convert.ToHexStringLower(SHA256.HashData(bytes)).Equals(expected, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Help resource digest mismatch.");
        }

        return bytes;
    }

    private static void Unique(JsonElement element)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        if (element.EnumerateObject().Any(property => !names.Add(property.Name)))
        {
            throw new InvalidDataException("Duplicate help property.");
        }
    }
}
