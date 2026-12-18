// <copyright file="GuideWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using Hardening.Domain;

/// <summary>Displays the offline guide, chapter navigation and catalog article index.</summary>
internal sealed class GuideWindow : Window
{
    private readonly RuleHelp _help;
    private readonly IReadOnlyList<CatalogEntry> _catalog;
    private readonly ListBox _index = new();
    private readonly ComboBox _chapters = new();
    private readonly string[] _sections;
    private readonly TextBox _search = new();
    private readonly TextBox _text = new() { IsReadOnly = true, TextWrapping = TextWrapping.Wrap, FontSize = 15, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(10) };

    /// <summary>Initializes a new instance of the <see cref="GuideWindow"/> class using validated help articles and catalog entries.</summary>
    /// <param name="help">The offline help collection.</param>
    /// <param name="catalog">The catalog supplying the article index.</param>
    internal GuideWindow(RuleHelp help, IReadOnlyList<CatalogEntry> catalog)
    {
        this._help = help;
        this._catalog = catalog;
        this._sections = help.Guide.Split("\n\n", StringSplitOptions.RemoveEmptyEntries)
            .Where(part => char.IsAsciiDigit(part[0])).ToArray();
        this.Title = "Help — engineering preview";
        this.Width = 1000;
        this.Height = 720;
        this.MinWidth = 500;
        this.MinHeight = 350;
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var panel = new DockPanel { Margin = new Thickness(12) };
        var heading = new TextBlock { Text = $"Offline guide — {help.Count} of {catalog.Count} rule articles drafted", FontWeight = FontWeights.Bold, FontSize = 17, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8) };
        DockPanel.SetDock(heading, Dock.Top);
        panel.Children.Add(heading);
        this.AddSearchBar(panel);
        var close = new Button { Content = "Close", IsCancel = true, HorizontalAlignment = HorizontalAlignment.Right, Width = 100, FontSize = 15, Margin = new Thickness(0, 8, 0, 0) };
        DockPanel.SetDock(close, Dock.Bottom);
        panel.Children.Add(close);
        AutomationProperties.SetName(this._index, "Rule article index");
        AutomationProperties.SetName(this._text, "Guide article text");
        this.ConfigureIndex();
        this._index.SelectionChanged += (_, _) =>
        {
            if (this._index.SelectedItem is CatalogEntry entry && help.Find(entry.Id) is { } article)
            {
                this._chapters.SelectedIndex = -1;
                this._text.Text = entry.Id + " — " + entry.Label + Environment.NewLine + Environment.NewLine + article.Article;
            }
        };
        var readingPane = new Grid();
        readingPane.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star), MaxWidth = 320 });
        readingPane.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
        Grid.SetColumn(this._text, 1);
        readingPane.Children.Add(this._index);
        readingPane.Children.Add(this._text);
        panel.Children.Add(readingPane);
        this.Content = panel;
        this._text.Text = help.Guide;
        this.Populate();
        this.PreviewKeyDown += this.CloseOnEscape;
    }

    /// <summary>Gets the number of available guide chapters.</summary>
    internal int ChapterCount => this._chapters.Items.Count;

    /// <summary>Gets the currently displayed guide or article text.</summary>
    internal string VisibleText => this._text.Text;

    /// <summary>Gets the number of visible catalog search results.</summary>
    internal int VisibleCount => this._index.Items.Count;

    /// <summary>Selects the unique visible result matching an exact catalog identifier.</summary>
    /// <param name="id">The identifier to select.</param>
    internal void SelectExactResult(string id) =>
        this._index.SelectedItem = this._index.Items.Cast<CatalogEntry>().Single(row => string.Equals(row.Id, id, StringComparison.Ordinal));

    /// <summary>Selects a chapter by its index.</summary>
    /// <param name="chapter">The chapter index.</param>
    internal void SelectChapter(int chapter) => this._chapters.SelectedIndex = chapter;

    /// <summary>Updates the guide search field to filter the catalog index.</summary>
    /// <param name="query">The search text.</param>
    internal void SearchFor(string query) => this._search.Text = query;

    private void ConfigureIndex()
    {
        this._index.FontSize = 15;
        var label = new FrameworkElementFactory(typeof(TextBlock));
        label.SetBinding(TextBlock.TextProperty, new Binding(nameof(CatalogEntry.Label)));
        label.SetValue(TextBlock.TextWrappingProperty, TextWrapping.Wrap);
        this._index.ItemTemplate = new DataTemplate { VisualTree = label };
        this._index.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        ScrollViewer.SetHorizontalScrollBarVisibility(this._index, ScrollBarVisibility.Disabled);
    }

    private void AddSearchBar(DockPanel panel)
    {
        ArgumentNullException.ThrowIfNull(panel);
        var bar = new Grid { Margin = new Thickness(0, 0, 0, 8) };
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        bar.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        bar.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        bar.Children.Add(new TextBlock { Text = "Search rule ID, name or topic:", FontSize = 15, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center });
        AutomationProperties.SetName(this._search, "Search rule ID, name or topic");
        Grid.SetColumn(this._search, 1);
        this._search.FontSize = 15;
        this._search.MinHeight = 28;
        this._search.TextChanged += (_, _) => this.Populate();
        bar.Children.Add(this._search);
        var contents = new Button { Content = new TextBlock { Text = "Guide contents", FontSize = 15, TextWrapping = TextWrapping.Wrap }, Margin = new Thickness(0, 4, 4, 0) };
        AutomationProperties.SetName(contents, "Guide contents");
        Grid.SetRow(contents, 1);
        contents.Click += this.ShowGuideContents;
        bar.Children.Add(contents);
        this._chapters.FontSize = 15;
        this._chapters.Margin = new Thickness(0, 4, 0, 0);
        AutomationProperties.SetName(this._chapters, "Guide chapter");
        Grid.SetRow(this._chapters, 1);
        Grid.SetColumn(this._chapters, 1);
        this._chapters.ItemsSource = this._sections.Select(section => section.Split('\n', 2)[0]).ToArray();
        this._chapters.SelectionChanged += (_, _) =>
        {
            if (this._chapters.SelectedIndex >= 0)
            {
                this._index.SelectedItem = null;
                this._text.Text = this._sections[this._chapters.SelectedIndex];
            }
        };
        bar.Children.Add(this._chapters);
        var navigation = new ScrollViewer
        {
            Content = bar,
            MaxHeight = 120,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
        DockPanel.SetDock(navigation, Dock.Top);
        panel.Children.Add(navigation);
    }

    private void ShowGuideContents(object sender, RoutedEventArgs e)
    {
        this._chapters.SelectedIndex = -1;
        this._index.SelectedItem = null;
        this._text.Text = this._help.Guide;
    }

    private void CloseOnEscape(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            e.Handled = true;
            this.Close();
        }
    }

    private void Populate()
    {
        var query = this._search.Text.Trim();
        this._index.ItemsSource = this._catalog.Where(r => this._help.Find(r.Id) is not null &&
            (r.Id.Contains(query, StringComparison.OrdinalIgnoreCase) || r.Label.Contains(query, StringComparison.OrdinalIgnoreCase) || r.Topic.Contains(query, StringComparison.OrdinalIgnoreCase))).ToArray();
    }
}
