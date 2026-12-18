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
}
