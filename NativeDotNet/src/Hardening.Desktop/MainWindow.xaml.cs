using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Hardening.Domain;
using Hardening.Windows;
namespace Hardening.Desktop;
public sealed class PreviewRow(CatalogEntry entry,int build) : INotifyPropertyChanged
{
    public CatalogEntry Entry {get;}=entry;
    public bool Applicable {get;}=entry.Applicable(build);
    private bool selected;
    private string live="Not scanned";
    public bool Selected {get=>selected;set{if(selected==value)return;selected=value&&Applicable;Changed();Changed(nameof(Desired));Changed(nameof(RowStatus));}}
    public string CurrentPolicy=>"Unknown — not implemented";
    public string Live {get=>live;set{live=value;Changed();}}
    public string Desired=>Selected?Entry.EffectiveDesired:"Unchanged";
    public string RowStatus=>!Applicable?"Unsupported build":Selected?"Unknown / unreadable":"Not targeted";
    public event PropertyChangedEventHandler? PropertyChanged;
    private void Changed([CallerMemberName]string? name=null)=>PropertyChanged?.Invoke(this,new(name));
}
public partial class MainWindow : Window
{
    private readonly IReadOnlyList<CatalogEntry> records;
    private readonly List<PreviewRow> rows;
    private readonly ICollectionView view;
    private readonly int build=Environment.OSVersion.Version.Build;
    public MainWindow(IReadOnlyList<CatalogEntry> catalog)
    {
        records=catalog;
        rows=records.Select(r=>new PreviewRow(r,build)).ToList();
        view=CollectionViewSource.GetDefaultView(rows);
        InitializeComponent();
        RowsGrid.ItemsSource=view;
        foreach(var row in rows)row.PropertyChanged+=(_,e)=>{if(e.PropertyName==nameof(PreviewRow.Selected)) UpdateStatus();};
        UpdateStatus();
    }
    private void UpdateStatus()=>Status.Text=$"{rows.Count(r=>r.Selected)} selected / {rows.Count} controls — Windows build {build}";
    private void SetPreset(Preset p){var ids=Selection.ForPreset(records,p,build);foreach(var row in rows)row.Selected=ids.Contains(row.Entry.Id);UpdateStatus();}
    private void MinimumClick(object sender,RoutedEventArgs e)=>SetPreset(Preset.Minimum);
    private void MediumClick(object sender,RoutedEventArgs e)=>SetPreset(Preset.Medium);
    private void MaximalClick(object sender,RoutedEventArgs e)=>SetPreset(Preset.Maximal);
    private void ClearClick(object sender,RoutedEventArgs e){foreach(var row in rows)row.Selected=false;}
    private void PreviewClick(object sender,RoutedEventArgs e)
    {
        var ids=rows.Where(r=>r.Selected).Select(r=>r.Entry.Id).ToHashSet(StringComparer.Ordinal);
        var warnings=Selection.Warnings(records,ids);
        MessageBox.Show(warnings.Count==0?"No selection warnings in the implemented subset.":string.Join(Environment.NewLine,warnings),"Preview warnings");
    }
    private void FilterChanged(object sender,TextChangedEventArgs e)
    {
        if(FilterBox is null)return;
        var query=FilterBox.Text.Trim();
        view.Filter=o=>o is PreviewRow r && (r.Entry.Id.Contains(query,StringComparison.OrdinalIgnoreCase)||r.Entry.Label.Contains(query,StringComparison.OrdinalIgnoreCase)||r.Entry.Topic.Contains(query,StringComparison.OrdinalIgnoreCase));
    }
    private async void RefreshClick(object sender,RoutedEventArgs e)
    {
        RefreshButton.IsEnabled=false;
        try{
            var results=await Task.Run(()=>records.Select(RegistryReader.Observe).ToArray());
            for(int i=0;i<rows.Count;i++)rows[i].Live=results[i].Display;
            Status.Text=$"Registry scan completed at {DateTimeOffset.Now:g}; {results.Count(r=>r.Known)} known live values. Policy remains unknown.";
        }catch(Exception ex){MessageBox.Show(ex.Message,"Read-only scan failed");}
        finally{RefreshButton.IsEnabled=true;}
    }
}