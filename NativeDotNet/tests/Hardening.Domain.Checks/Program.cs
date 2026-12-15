using System.Text;
using System.Text.Json;
using Hardening.Domain;

var records=Catalog.LoadEmbedded();
int passed=0;
void Check(bool condition,string label){if(!condition) throw new InvalidOperationException(label); passed++; Console.WriteLine("PASS "+label);}
void Reject(byte[] bytes,string label){try{Catalog.Parse(bytes);}catch(Exception ex) when(ex is InvalidDataException or JsonException or FormatException or OverflowException){Check(true,label);return;}throw new InvalidOperationException("Accepted "+label);}
Check(records.Count==342,"catalog records");
Check(records.Select(r=>r.Id).Distinct().Count()==342,"unique IDs");
Check(Selection.ForPreset(records,Preset.Minimum,26300).Count==73,"Minimum 73");
Check(Selection.ForPreset(records,Preset.Medium,26300).Count==193,"Medium 193");
Check(Selection.ForPreset(records,Preset.Maximal,26300).Count==337,"Maximal 337");
Check(!Selection.ForPreset(records,Preset.Maximal,26300).Overlaps(records.Where(r=>r.CustomOnly).Select(r=>r.Id)),"custom exclusions");
Check(records.Count(r=>!r.Applicable(22620))==11 && records.All(r=>r.Applicable(22621)),"build boundaries");
Check(records.Single(r=>r.Id=="L001").EffectiveDesired=="Disabled","SMB effective target");
Check(records.Single(r=>r.Id=="L002").EffectiveDesired=="Disabled on adapters","NetBIOS effective target");
Check(records.Single(r=>r.Id=="L003").EffectiveDesired=="WPAD entry present","WPAD effective target");
Check(Selection.Warnings(records,new HashSet<string>{"R219","R105"}).Any(w=>w.StartsWith("INVALID",StringComparison.Ordinal)),"conflict warning");
Reject(Encoding.UTF8.GetBytes("[[]]"),"nested array");
var json=JsonSerializer.Serialize(records);
Reject(Encoding.UTF8.GetBytes(json.Replace("\"MinBuild\":22621","\"MinBuild\":[22621]",StringComparison.Ordinal)),"array MinBuild");
Reject(Encoding.UTF8.GetBytes(json.Replace("\"MinBuild\":22621","\"MinBuild\":2147483648",StringComparison.Ordinal)),"integer overflow");
Reject(Encoding.UTF8.GetBytes(json.Replace("\"Id\":\"R001\"","\"Id\":\"R001\",\"Id\":\"R001\"",StringComparison.Ordinal)),"duplicate property");
Reject(Encoding.UTF8.GetBytes(json.Replace("\"Id\":\"R002\"","\"Id\":\"R001\"",StringComparison.Ordinal)),"duplicate ID");
Console.WriteLine($"PASS {passed} checks. No Windows policy changes.");