using Microsoft.Win32;
using Hardening.Windows;
using Hardening.Domain;
void Check(bool result,string name){if(!result)throw new InvalidOperationException(name);Console.WriteLine("PASS "+name);}
Check(RegistryReader.Format(RegistryValueKind.DWord,-1)=="DWORD:4294967295","unsigned DWORD");
Check(RegistryReader.Format(RegistryValueKind.QWord,-1L)=="QWORD:18446744073709551615","unsigned QWORD");
Check(RegistryReader.Format(RegistryValueKind.String,"test")=="SZ:test","SZ");
Check(RegistryReader.Format(RegistryValueKind.ExpandString,"%TEMP%")=="EXSZ:%TEMP%","unexpanded string");
Check(!RegistryReader.Observe(Catalog.LoadEmbedded().First(r=>r.Kind=="Audit")).Known,"nonregistry unknown");
try { RegistryReader.Format(RegistryValueKind.DWord,"1"); throw new InvalidOperationException("Incorrect type accepted"); }catch(InvalidDataException){Console.WriteLine("PASS incorrect value type rejected");}
Console.WriteLine("PASS 6 checks. No Windows policy changes.");