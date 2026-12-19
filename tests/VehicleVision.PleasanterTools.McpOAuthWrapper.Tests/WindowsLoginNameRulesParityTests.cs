using System.Reflection;
using VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;
using CoreSecurity = VehicleVision.PleasanterTools.Core.Security;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Tests;

// ログイン名の規則を Core.Security の WindowsLoginResolver へ付け替えた（#316）あとも、付け替え前と同じ結果になることを確かめる。
public sealed class WindowsLoginNameRulesParityTests
{
    // 付け替え前の判定を、そのまま写した参照実装。突き合わせ試験で「正」として使う。製品のコードからは参照しない。
    private static string? ReferenceResolve(bool isAuthenticated, string? authenticationType, bool isAnonymousOrGuest, string? name,
        IReadOnlyCollection<string> allowedDomains, WindowsLoginIdFormat format, out string failure)
    {
        string[] trusted = ["Negotiate", "Kerberos", "NTLM"];
        failure = "";
        if (!isAuthenticated)
        {
            failure = "認証されていない";
            return null;
        }

        if (authenticationType is null || !trusted.Contains(authenticationType, StringComparer.OrdinalIgnoreCase))
        {
            failure = "信頼しない認証方式";
            return null;
        }

        if (isAnonymousOrGuest)
        {
            failure = "匿名またはゲスト";
            return null;
        }

        if (string.IsNullOrWhiteSpace(name) || name.Length > 512 || name.Any(char.IsControl))
        {
            failure = "ログイン名が空または不正";
            return null;
        }

        var split = name.IndexOf('\\');
        var domain = split > 0 ? name[..split] : null;
        var account = split >= 0 ? name[(split + 1)..] : name;
        if (account.Length == 0)
        {
            failure = "ログイン名が空または不正";
            return null;
        }

        if (allowedDomains.Count > 0 && (domain is null || !allowedDomains.Contains(domain, StringComparer.OrdinalIgnoreCase)))
        {
            failure = "許可外のドメイン";
            return null;
        }

        return format == WindowsLoginIdFormat.AccountName ? account : name;
    }

    private static void AssertSame(bool authenticated, string? type, bool anonymous, string? name, string[] domains, WindowsLoginIdFormat format)
    {
        var expected = ReferenceResolve(authenticated, type, anonymous, name, domains, format, out var expectedFailure);
        var actual = WindowsLoginNameRules.Resolve(authenticated, type, anonymous, name, domains, format, out var actualFailure);
        Assert.True(expected == actual && expectedFailure == actualFailure,
            $"auth={authenticated} type={type} anon={anonymous} nameLength={name?.Length} domains={domains.Length} format={format}: " +
            $"expected ({expected is not null}, {expectedFailure}), actual ({actual is not null}, {actualFailure})");
    }

    private static readonly string?[] Names =
    [
        null, "", " ", "\t", "a", "CORP\\a", "corp\\a", "CORP\\", "\\a", "\\", "CORP\\a\\b", "a\\b\\c", "x@corp.example", "CORP\\a b",
        "CORP\\a\nb", "CORP\\a\0", "CORP\\a\u0085", "CORP\\\u3042", new string('a', 511), new string('a', 512), new string('a', 513),
        "CORP\\" + new string('a', 506), "CORP\\" + new string('a', 507), "OTHER\\a", "other\\a", "CORP.EXAMPLE\\a"
    ];

    [Fact]
    public void 認証状態と方式と名前と許可ドメインを網羅した組み合わせで付け替え前と同じ結果になる()
    {
        string?[] types = [null, "", "Negotiate", "kerberos", "NTLM", "Basic", "Digest", "Bearer"];
        string[][] domainLists = [[], ["CORP"], ["corp", "X"], ["OTHER"], ["CORP.EXAMPLE"]];
        var compared = 0;
        foreach (var authenticated in new[] { true, false })
        {
            foreach (var type in types)
            {
                foreach (var anonymous in new[] { true, false })
                {
                    foreach (var name in Names)
                    {
                        foreach (var domains in domainLists)
                        {
                            foreach (var format in Enum.GetValues<WindowsLoginIdFormat>())
                            {
                                AssertSame(authenticated, type, anonymous, name, domains, format);
                                compared++;
                            }
                        }
                    }
                }
            }
        }

        Assert.Equal(2 * 8 * 2 * Names.Length * 5 * 2, compared);
    }

    [Fact]
    public void 乱数で作った名前でも付け替え前と同じ結果になる()
    {
        var random = new Random(316);
        const string alphabet = "abAB\\\\\\ .@\t\n\u0085\u3042";
        for (var i = 0; i < 20000; i++)
        {
            var name = new string(Enumerable.Range(0, random.Next(0, 9)).Select(_ => alphabet[random.Next(alphabet.Length)]).ToArray());
            string[] domains = random.Next(3) == 0 ? [] : [random.Next(2) == 0 ? "ab" : "AB"];
            AssertSame(true, "Negotiate", false, name, domains, random.Next(2) == 0 ? WindowsLoginIdFormat.Exact : WindowsLoginIdFormat.AccountName);
        }
    }

    [Fact]
    public void Coreの公開された理由のコードは全て既存の分類へ写せる()
    {
        var reasons = typeof(CoreSecurity.WindowsLoginResolver)
            .GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.FlattenHierarchy)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string) && f.Name.EndsWith("Reason", StringComparison.Ordinal))
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToList();
        Assert.NotEmpty(reasons);
        string[] classifications =
            ["認証されていない", "信頼しない認証方式", "匿名またはゲスト", "ログイン名が空または不正", "許可外のドメイン"];
        var mapped = reasons.Select(WindowsLoginNameRules.FailureClassification).ToList();
        // 未知のコードの既定（認証されていない）へ落ちていないこと。コードごとに別の分類へ写っていること。
        Assert.Equal(reasons.Count, mapped.Distinct().Count());
        Assert.All(mapped, c => Assert.Contains(c, classifications));
        Assert.Equal(classifications.Length, reasons.Count);
        Assert.Equal("認証されていない", WindowsLoginNameRules.FailureClassification(CoreSecurity.WindowsLoginResolver.NotAuthenticatedReason));
    }
}
