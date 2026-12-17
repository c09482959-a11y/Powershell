// <copyright file="TypedSnapshotChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Text;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for typed snapshot width, absence and collection representation.</summary>
internal static class TypedSnapshotChecks
{
    private static readonly string[] ExpectedItems = { "A", string.Empty, "A", "B\rC" };

    /// <summary>Executes the checks for typed snapshot width, absence and collection representation.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        var catalog = Catalog.LoadEmbedded();
        int count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        string Fixture(string exists, string kind, string value) => $"""
<Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>
<I32 N="Schema">1</I32><S N="CatalogHash">{Catalog.ExpectedHash}</S><B N="Pending">true</B>
<S N="Preset">Minimum</S><S N="Mode">Custom</S><S N="RunDir">fixture</S><Obj N="Desired"><LST><S>R001</S></LST></Obj>
<Obj N="Managed"><DCT><En><S N="Key">R001</S><Obj N="Value"><DCT>
<En><S N="Key">Kind</S><S N="Value">Registry</S></En><En><S N="Key">Prior</S><S N="Value">CLEAR</S></En><En><S N="Key">HadPolicy</S><B N="Value">false</B></En>
<En><S N="Key">Live</S><Obj N="Value"><DCT>
<En><S N="Key">Exists</S><B N="Value">{exists}</B></En><En><S N="Key">Kind</S>{kind}</En><En><S N="Key">Value</S>{value}</En>
</DCT></Obj></En></DCT></Obj></En></DCT></Obj></MS></Obj></Objs>
""";
        RegistrySnapshotValue Read(string xml)
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            return LegacyRegistryPrior.InspectTyped(stream, catalog).Single().Snapshot!;
        }

        void Reject(string xml, string label)
        {
            try
            {
                Read(xml);
            }
            catch (InvalidDataException)
            {
                Check(ok: true, label);
                return;
            }

            throw new InvalidOperationException("Accepted " + label);
        }

        string K(string k) => "<S N=\"Value\">" + k + "</S>";
        const string nil = "<Nil N=\"Value\"/>";
        Check(Read(Fixture("false", nil, nil)) == new RegistrySnapshotValue(Exists: false, Kind: null, Value: null), "absent live value");
        Check(string.Equals(Read(Fixture("true", K("DWord"), "<I32 N=\"Value\">-1</I32>")).Value, "4294967295", StringComparison.Ordinal), "DWORD bit preservation");
        Check(string.Equals(Read(Fixture("true", K("QWord"), "<I64 N=\"Value\">-1</I64>")).Value, "18446744073709551615", StringComparison.Ordinal), "QWORD bit preservation");
        Check(Read(Fixture("true", K("String"), "<S N=\"Value\"></S>")).Value is { Length: 0 }, "empty string preserved");
        Check(string.Equals(Read(Fixture("true", K("ExpandString"), "<S N=\"Value\">%TEMP%</S>")).Value, "%TEMP%", StringComparison.Ordinal), "expand string unexpanded");
        Check(string.Equals(Read(Fixture("true", K("Binary"), "<BA N=\"Value\">AAH/</BA>")).Value, "0001FF", StringComparison.Ordinal), "binary preserved");
        Reject(Fixture("false", K("String"), nil), "absent with kind");
        Reject(Fixture("true", K("DWord"), "<S N=\"Value\">1</S>"), "wrong scalar tag");
        Reject(Fixture("true", K("DWord"), "<I32 N=\"Value\">2147483648</I32>"), "numeric overflow");
        CheckStringAndCollectionSnapshots(Fixture, K, Read, Reject, Check);
        return count;
    }

    private static void CheckStringAndCollectionSnapshots(
        Func<string, string, string, string> fixture,
        Func<string, string> kind,
        Func<string, RegistrySnapshotValue> read,
        Action<string, string> reject,
        Action<bool, string> check)
    {
        check(string.Equals(read(fixture("true", kind("String"), "<S N=\"Value\">_x000D_</S>")).Value, "\r", StringComparison.Ordinal), "CLIXML CR escape");
        check(read(fixture("true", kind("MultiString"), "<Obj N=\"Value\"><LST/></Obj>")).Items?.Count == 0, "empty multi-string");
        reject(fixture("true", kind("Binary"), "<BA N=\"Value\">!</BA>"), "invalid binary");
        reject(fixture("true", kind("String"), "<Ref N=\"Value\" RefId=\"1\"/>"), "unresolved reference");
        check(string.Equals(read(fixture("true", kind("String"), "<S N=\"Value\">_x005F_x000D_</S>")).Value, "_x000D_", StringComparison.Ordinal), "escaped underscore not decoded twice");
        check(string.Equals(read(fixture("true", kind("String"), "<S N=\"Value\">_xD83D__xDE00_</S>")).Value, "\U0001F600", StringComparison.Ordinal), "escaped surrogate pair");
        reject(fixture("true", kind("String"), "<S N=\"Value\">_x0000_</S>"), "embedded NUL");
        reject(fixture("true", kind("String"), "<S N=\"Value\">_xD800_</S>"), "unpaired surrogate");
        var items = read(fixture("true", kind("MultiString"), "<Obj N=\"Value\"><TN RefId=\"1\"><T>System.String[]</T></TN><LST><S>A</S><S></S><S>A</S><S>B_x000D_C</S></LST></Obj>")).Items;
        check(items is not null && items.SequenceEqual(ExpectedItems, StringComparer.Ordinal), "multi-string order empty members and duplicates");
        var limitItems = string.Concat(Enumerable.Repeat("<S>x</S>", 65536));
        var limitFixture = "<Obj N=\"Value\"><LST>" + limitItems + "</LST></Obj>";
        check(read(fixture("true", kind("MultiString"), limitFixture)).Items?.Count == 65536, "multi-string maximum supported item count");
        var oversizedMultiString = fixture("true", kind("MultiString"), "<Obj N=\"Value\"><LST>" + limitItems + "<S>x</S></LST></Obj>");
        reject(oversizedMultiString, "multi-string exceeds maximum item count");
        reject(fixture("true", kind("MultiString"), "<Obj N=\"Value\"><LST><Ref RefId=\"2\"/></LST></Obj>"), "multi-string reference rejected");
        reject(fixture("true", kind("MultiString"), "<Obj N=\"Value\"><LST><I32>1</I32></LST></Obj>"), "multi-string wrong element type");
    }
}
