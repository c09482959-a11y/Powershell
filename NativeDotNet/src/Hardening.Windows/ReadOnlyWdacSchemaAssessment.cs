// <copyright file="ReadOnlyWdacSchemaAssessment.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

// Non-authorizing bounded, in-memory copied WDAC XML and XSD evidence.
namespace Hardening.Windows;

using System.Security.Cryptography;
using System.Xml;
using System.Xml.Schema;

/// <summary>Fail-closed in-memory copied WDAC XML schema inspection without policy writes.</summary>
public static class ReadOnlyWdacSchemaAssessment
{
    private const string Namespace = "urn:schemas-microsoft-com:sipolicy";

    /// <summary>Inspects bounded copied WDAC policy and schema bytes in memory only.</summary>
    /// <param name="xml">The copied, untrusted WDAC policy XML bytes.</param>
    /// <param name="xsd">The independently supplied, untrusted schema bytes.</param>
    /// <returns>A source-only assessment that never authorizes host-policy changes.</returns>
    public static WdacSchemaAssessment Inspect(ReadOnlyMemory<byte> xml, ReadOnlyMemory<byte> xsd)
    {
        if (xml.IsEmpty || xml.Length > 1_000_000 || xsd.IsEmpty || xsd.Length > 128_000)
        {
            throw new InvalidDataException("Copied WDAC XML or XSD exceeds bounded input limits.");
        }

        string sourceHash = Convert.ToHexStringLower(SHA256.HashData(xml.Span));
        string schemaHash = Convert.ToHexStringLower(SHA256.HashData(xsd.Span));
        var schemaSettings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 128_000,
            MaxCharactersFromEntities = 0,
        };

        try
        {
            return InspectSchema(xml, xsd, sourceHash, schemaHash, schemaSettings);
        }
        catch (XmlException ex)
        {
            throw new InvalidDataException("Copied WDAC schema or XML is malformed.", ex);
        }
        catch (XmlSchemaException ex)
        {
            throw new InvalidDataException("Copied WDAC schema is invalid.", ex);
        }
    }

    /// <summary>Inspects the same bounded copied WDAC schema within the original exception boundary.</summary>
    private static WdacSchemaAssessment InspectSchema(
        ReadOnlyMemory<byte> xml,
        ReadOnlyMemory<byte> xsd,
        string sourceHash,
        string schemaHash,
        XmlReaderSettings schemaSettings)
    {
        var schemas = new XmlSchemaSet { XmlResolver = null };
        using (var bytes = new MemoryStream(xsd.ToArray(), writable: false))
        using (var reader = XmlReader.Create(bytes, schemaSettings))
        {
            schemas.Add(Namespace, reader);
        }

        schemas.Compile();
        if (schemas.Count != 1)
        {
            throw new InvalidDataException("Copied WDAC schema is ambiguous.");
        }

        var counts = new SchemaValidationCounts();
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 1_000_000,
            MaxCharactersFromEntities = 0,
            Schemas = schemas,
            ValidationType = ValidationType.Schema,
            ValidationFlags = XmlSchemaValidationFlags.ProcessIdentityConstraints |
                XmlSchemaValidationFlags.ReportValidationWarnings,
        };
        settings.ValidationEventHandler += (_, e) =>
        {
            if (e.Severity == XmlSeverityType.Error)
            {
                counts.Errors++;
            }
            else
            {
                counts.Warnings++;
            }

            if (counts.Errors + counts.Warnings > 128)
            {
                throw new InvalidDataException("Too many copied WDAC schema findings.");
            }
        };

        using var content = new MemoryStream(xml.ToArray(), writable: false);
        using var document = XmlReader.Create(content, settings);
        while (document.Read())
        {
            // Streaming source validation only, never policy execution.
        }

        return new(sourceHash, schemaHash, counts.Errors == 0 && counts.Warnings == 0, counts.Errors, counts.Warnings);
    }

    private sealed class SchemaValidationCounts
    {
        public int Errors { get; set; }

        public int Warnings { get; set; }
    }
}
