# Windows ログインモード（#314）の実機試験の運転役。ブラウザーの代わりに、認可画面 → 開始 → return を順に叩く。
# 使い方: pwsh drive.ps1 -Mode default|none|wrong [-Base http://localhost:18314] [-WrongUser '<COMPUTERNAME>\nosuchuser']
#   default: 現在の Windows ユーザー（既定の資格情報。Negotiate/NTLM）
#   none   : 資格情報なし（401 の挑戦だけを見る）
#   wrong  : 存在しない ID と誤ったパスワード（NTLM）。実在の資格情報は使わない
param([ValidateSet('default', 'none', 'wrong')][string]$Mode = 'default', [string]$Base = 'http://localhost:18314', [string]$WrongUser = "$env:COMPUTERNAME\nosuchuser")
$ErrorActionPreference = 'Stop'
$handler = [System.Net.Http.HttpClientHandler]::new()
$handler.AllowAutoRedirect = $false
$handler.UseCookies = $true
switch ($Mode) {
    'default' { $handler.UseDefaultCredentials = $true }
    'wrong' { $handler.Credentials = [System.Net.NetworkCredential]::new($WrongUser, 'not-a-real-password') }
}
$http = [System.Net.Http.HttpClient]::new($handler)
$verifier = 'a' * 64
$challenge = [Convert]::ToBase64String([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
$redirect = [uri]::EscapeDataString('http://127.0.0.1:9/cb')
$url = "$Base/connect/authorize?client_id=test-client&response_type=code&scope=mcp%20offline_access&redirect_uri=$redirect&state=s&resource=$([uri]::EscapeDataString("$Base/mcp"))&code_challenge_method=S256&code_challenge=$challenge"
$page = $http.GetAsync($url).GetAwaiter().GetResult().Content.ReadAsStringAsync().GetAwaiter().GetResult()
function Hidden($html, $name) { [System.Net.WebUtility]::HtmlDecode(([regex]::Match($html, "name=`"$name`"[^>]*value=`"([^`"]*)`"")).Groups[1].Value) }
$action = [System.Net.WebUtility]::HtmlDecode(([regex]::Match($page, '<form[^>]*action="([^"]*windows/start[^"]*)"')).Groups[1].Value)
"authorize page: windows button form = $action"
$fields = [System.Collections.Generic.List[System.Collections.Generic.KeyValuePair[string, string]]]::new()
$fields.Add([System.Collections.Generic.KeyValuePair[string, string]]::new('__RequestVerificationToken', (Hidden $page '__RequestVerificationToken')))
$fields.Add([System.Collections.Generic.KeyValuePair[string, string]]::new('requestTicket', (Hidden $page 'requestTicket')))
$form = [System.Net.Http.FormUrlEncodedContent]::new($fields)
$start = $http.PostAsync("$Base$action", $form).GetAwaiter().GetResult()
"start: $([int]$start.StatusCode) -> $($start.Headers.Location.OriginalString.Split('&t=')[0])&t=..."
$ret = $http.GetAsync([uri]::new([uri]$Base, $start.Headers.Location)).GetAwaiter().GetResult()
$body = [System.Net.WebUtility]::HtmlDecode($ret.Content.ReadAsStringAsync().GetAwaiter().GetResult())
"return: $([int]$ret.StatusCode) WWW-Authenticate=$($ret.Headers.WwwAuthenticate -join ',')"
"consent reached (ticket present): $($body.Contains('name="ticket"'))"
$user = [regex]::Match($body, '<small>[^<]*</small><strong>([^<]*)</strong>').Groups[1].Value
if ($user) { "authenticated LoginId shown: $user" }
$alert = [regex]::Match($body, 'role="alert">([^<]*)<').Groups[1].Value
if ($alert) { "alert: $alert" }
