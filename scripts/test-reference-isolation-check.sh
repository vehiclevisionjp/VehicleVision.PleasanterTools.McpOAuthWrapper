#!/usr/bin/env bash
# reference-isolation-check.sh が、参照ソースの混入を検出し、DB のスキーマ名 Implem.Pleasanter を許すことを確かめる（ネットワーク不要）。
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/.." && pwd -P)"
mkdir -p "$repo_root/temp"
test_root="$(mktemp -d "$repo_root/temp/isolation-test.XXXXXX")"
trap 'rm -rf -- "$test_root"' EXIT
unset PLEASANTER_REFERENCE_DIR

# 空のリポジトリ（scripts/ に検査だけを置く）を作り、src/Sample.cs などへ内容を書いて検査を走らせる。
run_check() {
    local file="$1" content="$2"
    rm -rf -- "$test_root/repo"
    mkdir -p "$test_root/repo/scripts" "$test_root/repo/src"
    cp "$repo_root/scripts/reference-isolation-check.sh" "$test_root/repo/scripts/"
    printf '<Project />\n' > "$test_root/repo/Directory.Build.props"
    if [[ "$file" == Directory.Build.props ]]; then
        printf '%s\n' "$content" > "$test_root/repo/Directory.Build.props"
    else
        printf '%s\n' "$content" > "$test_root/repo/src/$file"
    fi
    bash "$test_root/repo/scripts/reference-isolation-check.sh" > "$test_root/output" 2>&1
}
expect_pass() {
    if ! run_check "$1" "$2"; then
        echo "通るはずの内容が失敗した: [$2]" >&2
        cat "$test_root/output" >&2
        exit 1
    fi
}
expect_fail() {
    if run_check "$1" "$2"; then
        echo "失敗するはずの内容が通った: [$2]" >&2
        exit 1
    fi
}

# 通る: DB のスキーマ名としての Implem.Pleasanter
expect_pass Sample.cs 'const string Schema = "Implem.Pleasanter";'
expect_pass Sample.cs 'var sql = "SELECT 1 FROM \"Implem.Pleasanter\".\"Users\"";'
expect_pass Sample.cs 'var sql = "SELECT 1 FROM [Implem.Pleasanter].[dbo].[Users]";'
expect_pass Sample.cs 'var expected = $"Database=Implem.Pleasanter;Host=db";'
expect_pass Sample.cs 'Assert.Equal("Implem.Pleasanter", options.Schema);'
expect_pass Sample.cs 'var schema = "implem.pleasanter";'
expect_pass Sample.cs 'x = "Implem.Pleasanter"; y = "Implem.Pleasanter"'

# 失敗: 参照ソースの取り込み
expect_fail Sample.cs 'using Implem.Pleasanter;'
expect_fail Sample.cs 'using Implem.Pleasanter.Models;'
expect_fail Sample.cs 'using static Implem.Libraries.Utilities.Strings;'
expect_fail Sample.cs 'using global::Implem.Pleasanter.Models;'
expect_fail Sample.cs 'namespace Implem.Pleasanter.Custom;'
expect_fail Sample.cs 'var m = new Implem.Pleasanter.Models.UserModel();'
expect_fail Sample.cs 'var m = new global::Implem.Pleasanter.Models.UserModel();'
expect_fail Sample.cs 'var u = Implem.Libraries.Utilities.Strings.Trim(x);'
expect_fail Sample.cs 'var d = Implem.DefinitionAccessor.Def.Name;'
expect_fail Sample.cs 'var p = "../_reference/Implem.Pleasanter/Foo.cs";'
expect_fail Sample.cs 'var schema = "Implem.Pleasanter"; var m = new Implem.Pleasanter.Models.UserModel();'
expect_fail Sample.csproj '<Project><ItemGroup><ProjectReference Include="..\_reference\Implem.Pleasanter\Implem.Pleasanter.csproj" /></ItemGroup></Project>'
expect_fail Sample.csproj '<Project><PropertyGroup><Schema>Implem.Pleasanter</Schema></PropertyGroup></Project>'
expect_fail Sample.csproj '<Project><ItemGroup><Reference Include="Implem.Libraries" /></ItemGroup></Project>'

# 通る: コメントの中の参照（根拠として書く）
expect_pass Sample.cs '// 参照: _reference/Implem.Pleasanter/Models/Users/UserModel.cs'
expect_pass Sample.cs '    /// 参照: <c>_reference/Implem.Pleasanter</c> の Sha512Cng。'
expect_pass Sample.cs '/* Implem.Libraries.Utilities を参考にした */'
expect_pass Sample.cs ' * Implem.ParameterAccessor の既定値と同じ。'
expect_pass Sample.cs '// using Implem.Pleasanter.Models;'
expect_pass Sample.cs 'var n = 1; // Implem.Libraries と同じ作法'
expect_pass Sample.csproj '<Project><!-- _reference/Implem.Pleasanter の版に合わせる --></Project>'
expect_pass Directory.Build.props '<Project><!-- 参照: _reference/Implem.Pleasanter --></Project>'
expect_pass Sample.cs '/// <c>Implem.Pleasanter.Models</c> の ...' 

# 失敗: コメントの除外が、コードの検出を弱めない
expect_fail Sample.cs 'var u = Implem.Libraries.Utilities.Strings.Trim(x); // 参照'
expect_fail Sample.cs 'using Implem.Pleasanter.Models; // 本体を使う'
expect_fail Sample.cs 'var m = new Implem.Pleasanter.Models.UserModel(); /// 文書コメントのように見せる'
expect_fail Sample.csproj '<Project><!-- 注 --><ProjectReference Include="..\_reference\Implem.Pleasanter\Implem.Pleasanter.csproj" /></Project>'
expect_fail Directory.Build.props '<Project><Import Project="_reference/Implem.Pleasanter/x.props" /></Project>'
expect_fail Directory.Build.props '<Project><!-- 注 --><Import Project="_reference/Implem.Pleasanter/x.props" /></Project>'
expect_pass Directory.Build.props '<Project>
  <!--
    参照元は _reference/Implem.Pleasanter（版）の csproj。
  -->
</Project>'
expect_fail Directory.Build.props '<Project>
  <!--
    注
  -->
  <Import Project="_reference/Implem.Pleasanter/x.props" />
</Project>'
expect_fail Directory.Build.props '<Project>
  <!-- 1 つ目 -->
  <Import Project="_reference/Implem.Pleasanter/x.props" />
  <!-- 2 つ目 -->
</Project>'

# 複数行のコメント
expect_pass Directory.Build.props '<Project>
  <!--
    参照元は _reference/Implem.Pleasanter（版）の csproj。
  -->
</Project>'
expect_fail Directory.Build.props '<Project>
  <!--
    注
  -->
  <Import Project="_reference/Implem.Pleasanter/x.props" />
</Project>'
expect_fail Directory.Build.props '<Project>
  <!-- 1 つ目 -->
  <Import Project="_reference/Implem.Pleasanter/x.props" />
  <!-- 2 つ目 -->
</Project>'

echo 'Reference isolation check test passed.'
