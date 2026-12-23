// <copyright file="CatalogWorkbookExport.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Xml;

/// <summary>Exports the verified original catalog as inert, macro-free Excel read-only evidence.</summary>
public static class CatalogWorkbookExport
{
    /// <summary>The maximum permitted XLSX byte length.</summary>
    private const int MaximumWorkbookBytes = 2 * 1024 * 1024;

    private const string SpreadsheetNs = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    private const string RelationNs = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    private const string PackageNs = "http://schemas.openxmlformats.org/package/2006/relationships";

    private const string ContentTypesXml =
        "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">" +
        "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>" +
        "<Default Extension=\"xml\" ContentType=\"application/xml\"/>" +
        "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>" +
        "<Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>" +
        "</Types>";

    private const string RootRelationshipsXml =
        "<Relationships xmlns=\"" + PackageNs + "\"><Relationship Id=\"rId1\" " +
        "Type=\"" + RelationNs + "/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>";

    private const string WorkbookXml =
        "<workbook xmlns=\"" + SpreadsheetNs + "\" xmlns:r=\"" + RelationNs + "\">" +
        "<sheets><sheet name=\"Original catalog\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>";

    private const string WorkbookRelationshipsXml =
        "<Relationships xmlns=\"" + PackageNs + "\"><Relationship Id=\"rId1\" " +
        "Type=\"" + RelationNs + "/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>";

    private static readonly string[] Headings =
    [
        "Id", "Kind", "Category", "Topic", "Label", "Scope", "Key", "Name",
        "Desired value", "Tier", "Page", "Reference", "Pros", "Cons",
        "Evidence", "Minimum build", "Custom only", "Policy admission",
    ];

    /// <summary>Creates a bounded XLSX with canonical catalog values, never host policy state.</summary>
    /// <param name="catalog">Complete original catalog, in canonical order.</param>
    /// <returns>Macro-free, non-authorizing Office Open XML workbook bytes.</returns>
    public static byte[] Export(IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        if (catalog.Count != Catalog.LoadEmbedded().Count ||
            RuleQualificationRegistry.Nonqualified(catalog).Count != catalog.Count)
        {
            throw new InvalidDataException("Only the fully original unqualified catalog may be exported.");
        }

        using var bytes = new MemoryStream();
        using (var zip = new ZipArchive(bytes, ZipArchiveMode.Create, leaveOpen: true))
        {
            AddLiteral(zip, "[Content_Types].xml", ContentTypesXml);
            AddLiteral(zip, "_rels/.rels", RootRelationshipsXml);
            AddLiteral(zip, "xl/workbook.xml", WorkbookXml);
            AddLiteral(zip, "xl/_rels/workbook.xml.rels", WorkbookRelationshipsXml);
            WriteWorksheet(zip, catalog);
        }

        if (bytes.Length == 0 || bytes.Length > MaximumWorkbookBytes)
        {
            throw new InvalidDataException("Canonical workbook exceeds strict XLSX size bound.");
        }

        return bytes.ToArray();
    }

    private static void AddLiteral(ZipArchive zip, string name, string xml)
    {
        var part = zip.CreateEntry(name, CompressionLevel.Optimal);
        part.LastWriteTime = new DateTimeOffset(1980, 1, 1, 0, 0, 0, TimeSpan.Zero);
        using var stream = part.Open();
        byte[] payload = Encoding.UTF8.GetBytes(xml);
        stream.Write(payload);
    }

    private static void WriteWorksheet(ZipArchive zip, IReadOnlyList<CatalogEntry> catalog)
    {
        var entry = zip.CreateEntry("xl/worksheets/sheet1.xml", CompressionLevel.Optimal);
        entry.LastWriteTime = new DateTimeOffset(1980, 1, 1, 0, 0, 0, TimeSpan.Zero);
        using var stream = entry.Open();
        using var writer = XmlWriter.Create(stream, new XmlWriterSettings
        {
            Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            CloseOutput = false,
            CheckCharacters = true,
        });
        writer.WriteStartDocument();
        writer.WriteStartElement("worksheet", SpreadsheetNs);
        writer.WriteStartElement("sheetData", SpreadsheetNs);
        WriteRow(writer, 1, Headings);
        for (int i = 0; i < catalog.Count; i++)
        {
            var c = catalog[i];
            string[] cells =
            [
                c.Id, c.Kind, c.Category, c.Topic, c.Label, c.Scope, c.Key, c.Name,
                c.Value, c.Tier, c.Page, c.Reference ?? string.Empty, c.Pros ?? string.Empty,
                c.Cons ?? string.Empty, c.Evidence ?? string.Empty,
                c.MinBuild?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                c.CustomOnly ? "true" : "false", "Pending independent approval — no Apply or Reset authority",
            ];
            WriteRow(writer, i + 2, cells);
        }

        writer.WriteEndElement();
        writer.WriteEndElement();
        writer.WriteEndDocument();
    }

    private static void WriteRow(XmlWriter writer, int row, string[] cells)
    {
        writer.WriteStartElement("row", SpreadsheetNs);
        writer.WriteAttributeString("r", row.ToString(CultureInfo.InvariantCulture));
        for (int i = 0; i < cells.Length; i++)
        {
            string value = cells[i];
            if (value.Length > 32767)
            {
                throw new InvalidDataException("Excel cell exceeds permitted text length.");
            }

            writer.WriteStartElement("c", SpreadsheetNs);
            writer.WriteAttributeString("r", ((char)('A' + i)).ToString() + row.ToString(CultureInfo.InvariantCulture));
            writer.WriteAttributeString("t", "inlineStr");
            writer.WriteStartElement("is", SpreadsheetNs);
            writer.WriteStartElement("t", SpreadsheetNs);
            writer.WriteAttributeString("xml", "space", "http://www.w3.org/XML/1998/namespace", "preserve");
            writer.WriteString(value);
            writer.WriteEndElement();
            writer.WriteEndElement();
            writer.WriteEndElement();
        }

        writer.WriteEndElement();
    }
}
