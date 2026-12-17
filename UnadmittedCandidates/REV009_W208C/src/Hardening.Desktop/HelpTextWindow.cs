// <copyright file="HelpTextWindow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

/// <summary>Displays a scrollable read-only offline help article.</summary>
internal sealed class HelpTextWindow : Window
{
    /// <summary>Gets the supplied article text.</summary>
    internal string ArticleText { get; }

    /// <summary>Initializes a new instance of the <see cref="HelpTextWindow"/> class with the supplied title and article text.</summary>
    /// <param name="title">The dialog title.</param>
    /// <param name="body">The article text to display.</param>
    internal HelpTextWindow(string title, string body)
    {
        this.Title = title;
        this.ArticleText = body;
        this.Width = 760;
        this.Height = 640;
        this.MinWidth = 400;
        this.MinHeight = 300;
        this.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var panel = new DockPanel { Margin = new Thickness(14) };
        var close = new Button { Content = "Close", IsCancel = true, Width = 100, Margin = new Thickness(0, 10, 0, 0), HorizontalAlignment = HorizontalAlignment.Right };
        DockPanel.SetDock(close, Dock.Bottom);
        panel.Children.Add(close);
        panel.Children.Add(new TextBox { Text = body, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, FontSize = 15, Padding = new Thickness(10), VerticalScrollBarVisibility = ScrollBarVisibility.Auto, AcceptsReturn = true });
        this.Content = panel;
        this.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape)
            {
                e.Handled = true;
                this.Close();
            }
        };
    }
}
