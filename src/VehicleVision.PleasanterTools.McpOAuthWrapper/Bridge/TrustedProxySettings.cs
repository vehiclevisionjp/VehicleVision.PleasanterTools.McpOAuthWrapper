using System.Net;
using IPNetwork = System.Net.IPNetwork;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Configuration;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.Bridge;

/// <summary>
/// 信頼するプロキシ（TrustedProxyAddresses・TrustedProxyNetworks・ForwardLimit）の検査と、転送ヘッダー ミドルウェアへの反映。
/// 信頼が黙って広がる（偽装を許す）方向にも、黙って狭まる（全利用者が同じ接続元に見える）方向にも倒れないよう、
/// 不正な値は起動時に拒否する。値そのものはメッセージに含めない。
/// </summary>
public static class TrustedProxySettings
{
    /// <summary>転送の段数の上限。現実のプロキシの段数（Front Door → Application Gateway → App Service でも数段）に対して十分に小さくする。</summary>
    public const int MaxForwardLimit = 10;

    /// <summary>IPv4 の CIDR で受け付ける最短のプレフィックス。10.0.0.0/8（最大の私設範囲）より広い範囲は公開 IP を大量に含むため拒否する。</summary>
    public const int MinIPv4Prefix = 8;

    /// <summary>IPv6 の CIDR で受け付ける最短のプレフィックス。fc00::/7（ULA、最大の私設範囲）より広い範囲は拒否する。</summary>
    public const int MinIPv6Prefix = 7;

    /// <summary>設定の生の値の検査。設定の結合は、配列でなく文字列で書かれた値や整数でない値を黙って捨てうるため、結合の前に確かめる。</summary>
    public static void ValidateRaw(IConfiguration general)
    {
        var problems = new List<string>();
        foreach (var name in new[] { "TrustedProxyAddresses", "TrustedProxyNetworks" })
        {
            var section = general.GetSection(name);
            if (section.Value is { Length: > 0 })
            {
                problems.Add($"{name} は配列で指定してください（環境変数では {name}__0 の形式）。");
            }
        }

        var limit = general.GetSection("ForwardLimit");
        if (limit.Value is not null && !int.TryParse(limit.Value, out _))
        {
            problems.Add("ForwardLimit が整数ではありません。");
        }

        if (problems.Count > 0)
        {
            throw new InvalidOperationException("信頼するプロキシの設定が不正です（黙って無視すると信頼の範囲が意図とずれるため起動しません）: " + string.Join(" ", problems));
        }
    }

    /// <summary>設定値（結合後）の検査。</summary>
    public static void Validate(BridgeOptions options)
    {
        var problems = new List<string>();
        for (var i = 0; i < options.TrustedProxyAddresses.Count; i++)
        {
            if (!IPAddress.TryParse(options.TrustedProxyAddresses[i]?.Trim(), out _))
            {
                problems.Add($"TrustedProxyAddresses の {i} 番目が IP アドレスではありません。");
            }
        }

        for (var i = 0; i < options.TrustedProxyNetworks.Count; i++)
        {
            if (!TryParseNetwork(options.TrustedProxyNetworks[i], out _, out var problem))
            {
                problems.Add($"TrustedProxyNetworks の {i} 番目が不正です。{problem}");
            }
        }

        if (options.ForwardLimit is < 1 or > MaxForwardLimit)
        {
            problems.Add($"ForwardLimit は 1～{MaxForwardLimit} で指定してください。");
        }
        else if (options.ForwardLimit > 1 && !options.UsesTrustedProxy)
        {
            problems.Add("ForwardLimit を 2 以上にするには、TrustedProxyAddresses か TrustedProxyNetworks が必要です（信頼するプロキシがないと転送ヘッダーは使われません）。");
        }

        if (problems.Count > 0)
        {
            throw new InvalidOperationException("信頼するプロキシの設定が不正です: " + string.Join(" ", problems));
        }
    }

    public static bool TryParseNetwork(string? text, out IPNetwork network, out string problem)
    {
        network = default;
        problem = "";
        var value = text?.Trim() ?? "";
        var slash = value.IndexOf('/');
        // IPNetwork は「10.0.0.1/8」のように後ろのビットが 1 の値を黙って 10.0.0.0/8 に丸めるため、アドレス部が丸め後と一致するか確かめる。
        if (slash < 0 || !IPNetwork.TryParse(value, out network)
            || !IPAddress.TryParse(value[..slash], out var written) || !written.Equals(network.BaseAddress))
        {
            // 「10.0.0.1/8」のように、プレフィックスより後ろのビットが 1 の値は IPNetwork が受け付けない。意図が曖昧なため直させる。
            problem = "CIDR 形式（例 10.0.0.0/16、2001:db8::/32）で、プレフィックスの長さより後ろのビットを 0 にして指定してください。";
            return false;
        }

        if (network.BaseAddress.IsIPv4MappedToIPv6)
        {
            problem = "IPv4 射影アドレス（::ffff:x.x.x.x）の CIDR は使えません。IPv4 の CIDR で指定してください。";
            return false;
        }

        var minimum = network.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? MinIPv4Prefix : MinIPv6Prefix;
        if (network.PrefixLength < minimum)
        {
            problem = $"広すぎる範囲は信頼できません（0.0.0.0/0 や ::/0 を含め、IPv4 は /{MinIPv4Prefix}、IPv6 は /{MinIPv6Prefix} より短いプレフィックスを拒否します）。実際のプロキシの範囲に絞ってください。";
            return false;
        }

        return true;
    }

    public static void Apply(ForwardedHeadersOptions forwarded, BridgeOptions options, string issuerHost)
    {
        forwarded.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
        // 利用者側（左）へ向かって、信頼できるプロキシが続く間だけ、この段数まで辿る。信頼外のアドレスに当たった時点で止まる。
        forwarded.ForwardLimit = options.ForwardLimit;
        forwarded.KnownProxies.Clear();
        forwarded.KnownIPNetworks.Clear();
        foreach (var address in options.TrustedProxyAddresses)
        {
            forwarded.KnownProxies.Add(IPAddress.Parse(address.Trim()));
        }

        foreach (var text in options.TrustedProxyNetworks)
        {
            TryParseNetwork(text, out var network, out _);
            forwarded.KnownIPNetworks.Add(network);
        }

        forwarded.AllowedHosts.Add(issuerHost);
    }
}
