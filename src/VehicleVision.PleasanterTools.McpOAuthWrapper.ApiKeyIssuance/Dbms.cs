namespace VehicleVision.PleasanterTools.McpOAuthWrapper.ApiKeyIssuance;

/// <summary>対応する DBMS（ラッパーの Rds.json の Dbms と同じ名前）。</summary>
public enum Dbms
{
    SqlServer,
    PostgreSql,
    MySql
}

public static class DbmsNames
{
    public const string List = "SQLServer | PostgreSQL | MySQL";

    public static bool TryParse(string? value, out Dbms dbms)
    {
        switch (value?.Trim().ToLowerInvariant())
        {
            case "sqlserver":
                dbms = Dbms.SqlServer;
                return true;
            case "postgresql":
                dbms = Dbms.PostgreSql;
                return true;
            case "mysql":
                dbms = Dbms.MySql;
                return true;
            default:
                dbms = default;
                return false;
        }
    }

    public static string Display(Dbms dbms) => dbms switch
    {
        Dbms.SqlServer => "SQLServer",
        Dbms.PostgreSql => "PostgreSQL",
        _ => "MySQL"
    };

    public static string Quote(Dbms dbms, string identifier) => dbms switch
    {
        Dbms.SqlServer => $"[{identifier}]",
        Dbms.MySql => $"`{identifier}`",
        _ => $"\"{identifier}\""
    };

    /// <summary>
    /// DB の現在時刻の式。本体の Sqls.CurrentDateTime と同じ式（McpServer とも同じ）。
    /// 本体 d54be4e20a404a2fea9a839b7649df2ff1c0f8c0 の Rds/Implem.SqlServer/SqlServerSqls.cs:15、Implem.PostgreSql/PostgreSqlSqls.cs:16、
    /// Implem.MySql/MySqlSqls.cs:17 を参照（2026-12-18）。
    /// </summary>
    public static string CurrentDateTime(Dbms dbms) => dbms switch
    {
        Dbms.SqlServer => "getdate()",
        Dbms.PostgreSql => "CURRENT_TIMESTAMP",
        _ => "CURRENT_TIMESTAMP(3)"
    };

    /// <summary>スキーマ名に使える文字（McpServer と同じ。識別子へそのまま入れるため、記号の混入を拒否する）。</summary>
    public static bool IsValidSchemaName(string? schema)
        => schema is not null && System.Text.RegularExpressions.Regex.IsMatch(schema, "^[A-Za-z0-9_.\\-]{1,128}$");
}
