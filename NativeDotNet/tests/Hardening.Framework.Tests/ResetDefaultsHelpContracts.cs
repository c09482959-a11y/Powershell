// <copyright file="ResetDefaultsHelpContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Xunit;

/// <summary>Checks REV009 help wording without mistaking source authenticity for semantic approval.</summary>
public sealed class ResetDefaultsHelpContracts
{
    /// <summary>Each of the 342 articles uses the correct reset operation and retains pending review.</summary>
    [Fact]
    public void EveryArticleStatesWindowsDefaultResetIsDisabledAndUnqualified()
    {
        RuleHelp help = RuleHelp.LoadEmbedded();
        var catalog = Catalog.LoadEmbedded();
        Assert.Equal(342, help.Count);
        foreach (var item in catalog)
        {
            var article = Assert.IsType<RuleArticle>(help.Find(item.Id));
            Assert.Contains("Apply and Reset to Windows Defaults remain disabled.", article.Article, StringComparison.Ordinal);
            Assert.Contains("Windows-default reset mapping requires independent verification", article.Article, StringComparison.Ordinal);
            Assert.Contains("Reset to Windows Defaults cannot recover prior custom settings", article.Article, StringComparison.Ordinal);
            Assert.Contains("existing authorized legacy recovery method", article.Article, StringComparison.Ordinal);
            Assert.DoesNotContain("Preserve an authenticated record of the original configuration", article.Article, StringComparison.Ordinal);
            Assert.DoesNotContain("Apply and Restore", article.Article, StringComparison.Ordinal);
            Assert.DoesNotContain("apply or restore settings", article.Article, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("Draft - independent semantic review pending", article.ReviewStatus);
        }
    }

    /// <summary>The offline guide states the native reset operation without promising a live policy write.</summary>
    [Fact]
    public void GuideUsesResetToWindowsDefaultsWithoutPromotingRestore()
    {
        string guide = RuleHelp.LoadEmbedded().Guide;
        Assert.Contains("native Apply and Reset to Windows Defaults", guide, StringComparison.Ordinal);
        Assert.DoesNotContain("native Apply and Restore", guide, StringComparison.Ordinal);
        Assert.Contains("cannot apply policies or reset them to Windows defaults", guide, StringComparison.Ordinal);
        Assert.Contains("will not restore earlier custom settings", guide, StringComparison.Ordinal);
        Assert.DoesNotContain("A future qualified Apply must capture originals", guide, StringComparison.Ordinal);
    }
}
