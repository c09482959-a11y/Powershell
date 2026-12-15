using System.Globalization;
using System.Security;
using System.Security.Principal;
using Hardening.Domain;
using Microsoft.Win32;

namespace Hardening.Windows;

public sealed record RegistryObservation(string Display, bool Known);
public static class RegistryReader
{
    public static RegistryObservation Observe(CatalogEntry row)
    {
        if(row.Kind!="Registry") return new("Not implemented",false);
        try
        {
            using var identity=WindowsIdentity.GetCurrent();
            if(row.Scope=="User" && (identity.IsSystem || identity.User is null || identity.User.IsWellKnown(WellKnownSidType.LocalServiceSid) || identity.User.IsWellKnown(WellKnownSidType.NetworkServiceSid)))
                return new("Interactive user identity unavailable",false);
            using var hive=RegistryKey.OpenBaseKey(row.Scope=="Computer" ? RegistryHive.LocalMachine : RegistryHive.CurrentUser, RegistryView.Registry64);
            using var key=hive.OpenSubKey(row.Key,writable:false);
            if(key is null || !key.GetValueNames().Contains(row.Name,StringComparer.OrdinalIgnoreCase)) return new("Not present",true);
            var kind=key.GetValueKind(row.Name);
            var raw=key.GetValue(row.Name,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
            return new(Format(kind,raw),true);
        }
        catch(Exception ex) when(ex is SecurityException or UnauthorizedAccessException or IOException or ArgumentException or InvalidDataException)
        { return new("Unknown / unreadable: "+ex.Message,false); }
    }
    public static string Format(RegistryValueKind kind,object? raw) => (kind,raw) switch
    {
        (RegistryValueKind.DWord,int v) => "DWORD:"+unchecked((uint)v).ToString(CultureInfo.InvariantCulture),
        (RegistryValueKind.QWord,long v) => "QWORD:"+unchecked((ulong)v).ToString(CultureInfo.InvariantCulture),
        (RegistryValueKind.String,string v) => "SZ:"+v,
        (RegistryValueKind.ExpandString,string v) => "EXSZ:"+v,
        (RegistryValueKind.MultiString,string[] v) => "MULTI_SZ:"+string.Join(",",v),
        (RegistryValueKind.Binary,byte[] v) => "BINARY:"+Convert.ToHexString(v),
        _ => throw new InvalidDataException("Unsupported or inconsistent registry type.")
    };
}