using System.Text.Json;

namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

/// <summary>API を使えるかの判定に使う Users と Tenants の値（SELECT だけで読む）。キーの値は含まない。</summary>
/// <param name="TenantFound">Tenants に行があるか。</param>
/// <param name="UserTimeZone">Users.TimeZone（本体の時刻帯の ID）。</param>
/// <param name="ContractDeadline">Tenants.ContractDeadline。</param>
public sealed record ApiAccessFacts(
    bool Disabled,
    bool Lockout,
    bool AllowApi,
    string? UserSettings,
    string? UserTimeZone,
    bool TenantFound,
    bool TenantDisableApi,
    string? TenantContractSettings,
    DateTime? ContractDeadline);

/// <summary>判定の結果。Allowed 以外は発行しない。</summary>
public enum ApiAccessVerdict
{
    Allowed,
    TenantNotFound,
    ContractExpired,
    ContractApiDisabled,
    Disabled,
    Lockout,
    ApiDisabled
}

/// <summary>
/// 利用者が API を使えるか。本体が API キーの要求で使う判定と同じ結果にする（McpServer の判定とも同じ順、#388）。
/// 本体のコードは使わず、挙動だけを合わせる。確認した本体: d54be4e20a404a2fea9a839b7649df2ff1c0f8c0（2026-12-18）。
/// 1) 契約の期限: Libraries/Requests/Context.cs:256、Libraries/Settings/ContractSettings.cs:72-76、Context.cs:632
///    （期限が MinTime 1900/1/1～MaxTime 2100/1/1 の範囲にあり、利用者の時刻帯の現在より前なら認証しない。保護テナントは除く）
/// 2) 契約の API: Libraries/General/Validators.cs:97-110（ContractSettings.Api == false なら拒否）
/// 3) 無効・ロックアウト: Context.cs:505-509（API キーでの利用者の検索の条件）
/// 4) 利用者・テナント・全体の API 禁止: Libraries/Settings/UserSettings.cs:102-108
///    （(!(全体の DisableApi || テナントの DisableApi) || Users.AllowApi) && UserSettings の DisableApi != true）
/// 本体のパラメーター（Api.Enabled、User.json の DisableApi、特権利用者、保護テナント）はラッパーにないため、本体の既定値
/// （API 有効、全体の禁止なし、特権利用者なし、保護テナントなし）で判定する。ログインの利用期限（LoginExpiration）は、本体が API キーの要求では見ないため、ここでは見ない。
/// </summary>
public static class ApiAccessRule
{
    private static readonly DateTime MinTime = new(1900, 1, 1);
    private static readonly DateTime MaxTime = new(2100, 1, 1);

    /// <param name="utcNow">現在（UTC）。</param>
    /// <param name="defaultTimeZone">利用者の時刻帯がない・読めないときの時刻帯（本体のサーバーの時刻帯。ラッパーでは DatabaseTimeZoneId）。</param>
    public static ApiAccessVerdict Evaluate(ApiAccessFacts facts, DateTime utcNow, TimeZoneInfo defaultTimeZone)
    {
        if (!facts.TenantFound)
        {
            return ApiAccessVerdict.TenantNotFound;
        }

        if (facts.ContractDeadline is { } deadline && deadline >= MinTime && deadline <= MaxTime
            && deadline < TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utcNow, DateTimeKind.Utc), UserTimeZone(facts.UserTimeZone, defaultTimeZone)))
        {
            return ApiAccessVerdict.ContractExpired;
        }

        if (ReadBool(facts.TenantContractSettings, "Api") == false)
        {
            return ApiAccessVerdict.ContractApiDisabled;
        }

        if (facts.Disabled)
        {
            return ApiAccessVerdict.Disabled;
        }

        if (facts.Lockout)
        {
            return ApiAccessVerdict.Lockout;
        }

        var allowed = (!facts.TenantDisableApi || facts.AllowApi) && ReadBool(facts.UserSettings, "DisableApi") != true;
        return allowed ? ApiAccessVerdict.Allowed : ApiAccessVerdict.ApiDisabled;
    }

    // 本体は Users.TimeZone と同じ ID の時刻帯を探し、なければサーバーの時刻のまま比べる（Libraries/Server/Times.cs:32-50、Models/Users/UserModel.cs:98-104）。
    private static TimeZoneInfo UserTimeZone(string? id, TimeZoneInfo fallback)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return fallback;
        }

        return TimeZoneInfo.TryFindSystemTimeZoneById(id, out var zone) ? zone : fallback;
    }

    /// <summary>
    /// 本体の設定の JSON（UserSettings・ContractSettings）から真偽値の項目を読む。本体と同じく、読めない JSON は「設定なし」（null）にする
    /// （本体は読めない設定を既定の設定として扱い、止めない）。項目名は大文字小文字を区別しない。
    /// </summary>
    internal static bool? ReadBool(string? json, string name)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            bool? value = null;
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (!string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var element = property.Value;
                value = element.ValueKind switch
                {
                    JsonValueKind.True => true,
                    JsonValueKind.False => false,
                    JsonValueKind.String when bool.TryParse(element.GetString(), out var parsed) => parsed,
                    JsonValueKind.Number when element.TryGetDouble(out var number) => number != 0,
                    // 型の合わない値は、本体では設定全体が読めない（既定の設定になる）。
                    JsonValueKind.Null => null,
                    _ => throw new JsonException()
                };
            }

            return value;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
