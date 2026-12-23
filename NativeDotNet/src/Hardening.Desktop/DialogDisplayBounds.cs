// <copyright file="DialogDisplayBounds.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using System.Windows;

/// <summary>Bounds offline-help dialogs to the WPF work-area estimate; physical per-monitor qualification is separate.</summary>
internal static class DialogDisplayBounds
{
    private const double Margin = 32;

    /// <summary>Calculates bounded dimensions without assigning a minimum larger than available space.</summary>
    /// <param name="preferredWidth">The preferredWidth argument supplied to Fit for bounded native qualification.</param>
    /// <param name="preferredHeight">The preferredHeight argument supplied to Fit for bounded native qualification.</param>
    /// <param name="minimumWidth">The minimumWidth argument supplied to Fit for bounded native qualification.</param>
    /// <param name="minimumHeight">The minimumHeight argument supplied to Fit for bounded native qualification.</param>
    /// <param name="workArea">The workArea argument supplied to Fit for bounded native qualification.</param>
    /// <returns>Safe fitted dimensions and minimum sizes.</returns>
    internal static (double Width, double Height, double MinWidth, double MinHeight) Fit(
        double preferredWidth, double preferredHeight, double minimumWidth, double minimumHeight, Rect workArea)
    {
        if (!double.IsFinite(preferredWidth) || !double.IsFinite(preferredHeight) ||
            !double.IsFinite(minimumWidth) || !double.IsFinite(minimumHeight) ||
            !double.IsFinite(workArea.Width) || !double.IsFinite(workArea.Height) ||
            preferredWidth <= 0 || preferredHeight <= 0 || minimumWidth <= 0 || minimumHeight <= 0 ||
            workArea.Width <= 0 || workArea.Height <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(workArea), "Work area and dialog dimensions must be finite and positive.");
        }

        double width = Math.Min(preferredWidth, Math.Max(1, workArea.Width - Margin));
        double height = Math.Min(preferredHeight, Math.Max(1, workArea.Height - Margin));
        return (width, height, Math.Min(minimumWidth, width), Math.Min(minimumHeight, height));
    }

    /// <summary>Bounds an offline-help dialog before its first visible render.</summary>
    /// <param name="window">The window argument supplied to Apply for bounded native qualification.</param>
    /// <param name="preferredWidth">The preferredWidth argument supplied to Apply for bounded native qualification.</param>
    /// <param name="preferredHeight">The preferredHeight argument supplied to Apply for bounded native qualification.</param>
    /// <param name="minimumWidth">The minimumWidth argument supplied to Apply for bounded native qualification.</param>
    /// <param name="minimumHeight">The minimumHeight argument supplied to Apply for bounded native qualification.</param>
    internal static void Apply(Window window, double preferredWidth, double preferredHeight, double minimumWidth, double minimumHeight)
    {
        ArgumentNullException.ThrowIfNull(window);
        var fitted = Fit(preferredWidth, preferredHeight, minimumWidth, minimumHeight, SystemParameters.WorkArea);
        window.Width = fitted.Width;
        window.Height = fitted.Height;
        window.MinWidth = fitted.MinWidth;
        window.MinHeight = fitted.MinHeight;
    }
}
