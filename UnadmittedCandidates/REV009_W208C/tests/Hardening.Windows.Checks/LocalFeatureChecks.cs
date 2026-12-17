// <copyright file="LocalFeatureChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using Hardening.Windows;

/// <summary>Contains checks for local feature and adapter observation decoding.</summary>
internal static class LocalFeatureChecks
{
    /// <summary>Executes the checks for local feature and adapter observation decoding.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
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

        Check(string.Equals(LocalFeatureReader.DecodeFeature(0).Display, "Absent", StringComparison.Ordinal), "SMB absent");
        Check(string.Equals(LocalFeatureReader.DecodeFeature(2).Display, "Disabled", StringComparison.Ordinal), "SMB disabled");
        Check(string.Equals(LocalFeatureReader.DecodeFeature(3).Display, "DisabledWithPayloadRemoved", StringComparison.Ordinal), "SMB removed");
        Check(string.Equals(LocalFeatureReader.DecodeFeature(4).Display, "Enabled", StringComparison.Ordinal), "SMB enabled");
        foreach (var value in new[] { 1, 5, 6, 7, 99 })
        {
            Check(!LocalFeatureReader.DecodeFeature(value).Known, "SMB unknown " + value.ToString(System.Globalization.CultureInfo.CurrentCulture));
        }

        var a = Guid.NewGuid();
        var b = Guid.NewGuid();
        Check(LocalFeatureReader.DecodeAdapter(a.ToString("D", System.Globalization.CultureInfo.InvariantCulture), 2u) is { Option: 2 }, "valid NetBIOS adapter decoded");
        Check(LocalFeatureReader.DecodeAdapter(a.ToString("B", System.Globalization.CultureInfo.InvariantCulture), 0u) is { Option: 0 }, "braced NetBIOS adapter decoded");
        Check(LocalFeatureReader.DecodeAdapter(id: null, option: 2u) is null, "missing NetBIOS adapter identifier rejected");
        Check(LocalFeatureReader.DecodeAdapter(id: a.ToString(), option: null) is null, "missing NetBIOS setting rejected");
        Check(LocalFeatureReader.DecodeAdapter(a.ToString(), 3u) is null, "invalid NetBIOS setting rejected");
        Check(LocalFeatureReader.DecodeAdapter(default(Guid).ToString(), 2u) is null, "empty NetBIOS adapter identifier rejected");
        Check(LocalFeatureReader.DecodeAdapter("not-a-guid", 2u) is null, "malformed NetBIOS adapter identifier rejected");
        Check(LocalFeatureReader.DecodeAdapter(a.ToString(), "2") is null, "string NetBIOS setting type rejected");
        Check(LocalFeatureReader.DecodeAdapter(a.ToString(), 2) is null, "signed NetBIOS setting type rejected");
        Check(string.Equals(LocalFeatureReader.SummarizeAdapters(new[] { new AdapterOption(a, 2), new AdapterOption(b, 2) }).Display, "Disabled (2 adapters)", StringComparison.Ordinal), "all adapters disabled");
        Check(string.Equals(LocalFeatureReader.SummarizeAdapters(new[] { new AdapterOption(a, 0), new AdapterOption(b, 2) }).Display, "Not disabled (1/2)", StringComparison.Ordinal), "mixed adapters");
        Check(!LocalFeatureReader.SummarizeAdapters(Array.Empty<AdapterOption>()).Known, "no adapters unknown");
        Check(!LocalFeatureReader.SummarizeAdapters(new[] { new AdapterOption(a, 2), new AdapterOption(a, 2) }).Known, "duplicate adapter unknown");
        Check(!LocalFeatureReader.SummarizeAdapters(new[] { new AdapterOption(a, 3) }).Known, "invalid option unknown");
        Check(!LocalFeatureReader.SummarizeAdapters(new[] { new AdapterOption(Guid.Empty, 2) }).Known, "invalid adapter ID unknown");
        var smb = LocalFeatureReader.ReadSmb();
        var netbios = LocalFeatureReader.ReadNetbios();
        Console.WriteLine("READ-ONLY SMB " + smb.Known + " " + smb.Display);
        Console.WriteLine("READ-ONLY NetBIOS " + netbios.Known + " " + netbios.Display);
        return count;
    }
}