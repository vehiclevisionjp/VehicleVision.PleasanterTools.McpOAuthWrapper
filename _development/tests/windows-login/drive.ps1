# Windows ログインモード（#314）の実機試験の運転役。ブラウザーの代わりに、認可画面 → 開始 → return を順に叩く。
# 使い方: pwsh drive.ps1 -Mode default|none|wrong [-Base http://localhost:18314] [-WrongUser '<COMPUTERNAME>\nosuchuser']
#   default: 現在の Windows ユーザー（既定の資格情報。Negotiate/NTLM）
#   none   : 資格情報なし（401 の挑戦だけを見る）
#   wrong  : 存在しない ID と誤ったパスワード（Negotiate）。実在の資格情報は使わない
#   user   : 環境変数 WINLOGIN_USER（COMPUTER\user）と WINLOGIN_PASSWORD の資格情報（CI の使い捨てのローカル利用者）
# -PassThru を付けると、表示の代わりに結果（StartStatus・ReturnStatus・WwwAuthenticate・ConsentReached・UserShown・Alert）を返す（CI の ci.ps1 が使う）。
# -Approve を付けると、同意画面で許可し、認可コードをトークンに交換して、結果の AccessToken に入れる（-PassThru と併用。クライアントは test-client）。
# -Language は Accept-Language に付ける（画面の文言を固定する）。
# -PathBase は Issuer のサブパス（例 /wrapper。サブアプリ配置）。Base の後ろに付けて、認可の要求と resource を組み立てる。
param([ValidateSet('default', 'none', 'wrong', 'user')][string]$Mode = 'default', [string]$Base = 'http://localhost:18314', [string]$WrongUser = "$env:COMPUTERNAME\nosuchuser",
    [ValidateSet('Negotiate')][string]$Scheme = 'Negotiate', [switch]$PassThru, [switch]$Approve, [string]$Language = '', [string]$PathBase = '')
$ErrorActionPreference = 'Stop'
$handler = [System.Net.Http.HttpClientHandler]::new()
$handler.AllowAutoRedirect = $false
$handler.UseCookies = $true
function Use-Credential([string]$user, [string]$password) {
    $cache = [System.Net.CredentialCache]::new()
    $cache.Add([uri]$Base, $Scheme, [System.Net.NetworkCredential]::new($user, $password))
    $handler.Credentials = $cache
}
switch ($Mode) {
    'default' { $handler.UseDefaultCredentials = $true }
    'wrong' { Use-Credential $WrongUser 'not-a-real-password' }
    'user' { Use-Credential $env:WINLOGIN_USER $env:WINLOGIN_PASSWORD }
}
$http = [System.Net.Http.HttpClient]::new($handler)
if ($Language) { $http.DefaultRequestHeaders.AcceptLanguage.ParseAdd($Language) }
function Say($text) { if (-not $PassThru) { $text } }
$verifier = 'a' * 64
$challenge = [Convert]::ToBase64String([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
$redirect = [uri]::EscapeDataString('http://127.0.0.1:9/cb')
$url = "$Base$PathBase/connect/authorize?client_id=test-client&response_type=code&scope=mcp%20offline_access&redirect_uri=$redirect&state=s&resource=$([uri]::EscapeDataString("$Base$PathBase/mcp"))&code_challenge_method=S256&code_challenge=$challenge"
$page = $http.GetAsync($url).GetAwaiter().GetResult().Content.ReadAsStringAsync().GetAwaiter().GetResult()
function Hidden($html, $name) { [System.Net.WebUtility]::HtmlDecode(([regex]::Match($html, "name=`"$name`"[^>]*value=`"([^`"]*)`"")).Groups[1].Value) }
$action = [System.Net.WebUtility]::HtmlDecode(([regex]::Match($page, '<form[^>]*action="([^"]*windows/start[^"]*)"')).Groups[1].Value)
Say "authorize page: windows button form = $action"
$fields = [System.Collections.Generic.List[System.Collections.Generic.KeyValuePair[string, string]]]::new()
$fields.Add([System.Collections.Generic.KeyValuePair[string, string]]::new('__RequestVerificationToken', (Hidden $page '__RequestVerificationToken')))
$fields.Add([System.Collections.Generic.KeyValuePair[string, string]]::new('requestTicket', (Hidden $page 'requestTicket')))
$form = [System.Net.Http.FormUrlEncodedContent]::new($fields)
$start = $http.PostAsync("$Base$action", $form).GetAwaiter().GetResult()
Say "start: $([int]$start.StatusCode) -> $($start.Headers.Location.OriginalString.Split('&t=')[0])&t=..."
$ret = $http.GetAsync([uri]::new([uri]$Base, $start.Headers.Location)).GetAwaiter().GetResult()
$body = [System.Net.WebUtility]::HtmlDecode($ret.Content.ReadAsStringAsync().GetAwaiter().GetResult())
$wwwAuthenticate = $ret.Headers.WwwAuthenticate -join ','
Say "return: $([int]$ret.StatusCode) WWW-Authenticate=$wwwAuthenticate"
$consent = $body.Contains('name="ticket"')
Say "consent reached (ticket present): $consent"
$user = [regex]::Match($body, '<small>[^<]*</small><strong>([^<]*)</strong>').Groups[1].Value
if ($user) { Say "authenticated LoginId shown: $user" }
$alert = [regex]::Match($body, 'role="alert">([^<]*)<').Groups[1].Value
if ($alert) { Say "alert: $alert" }
$accessToken = ''
if ($Approve -and $consent) {
    $page = $ret.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    $consentAction = [System.Net.WebUtility]::HtmlDecode(([regex]::Match($page, '<form method="post" action="([^"]*)"')).Groups[1].Value)
    $fields = [System.Collections.Generic.List[System.Collections.Generic.KeyValuePair[string, string]]]::new()
    foreach ($name in '__RequestVerificationToken', 'requestTicket', 'ticket') {
        $fields.Add([System.Collections.Generic.KeyValuePair[string, string]]::new($name, (Hidden $page $name)))
    }
    $fields.Add([System.Collections.Generic.KeyValuePair[string, string]]::new('decision', 'approve'))
    $approved = $http.PostAsync("$Base$consentAction", [System.Net.Http.FormUrlEncodedContent]::new($fields)).GetAwaiter().GetResult()
    # 許可の後は認可の URL へ戻り、そこから認可コードつきで redirect_uri へ送られる。
    $issued = $http.GetAsync([uri]::new([uri]$Base, $approved.Headers.Location)).GetAwaiter().GetResult()
    $code = [regex]::Match("$($issued.Headers.Location)", '[?&]code=([^&]+)').Groups[1].Value
    if ($code) {
        $pairs = [System.Collections.Generic.List[System.Collections.Generic.KeyValuePair[string, string]]]::new()
        foreach ($pair in @(@('grant_type', 'authorization_code'), @('code', [uri]::UnescapeDataString($code)), @('client_id', 'test-client'),
                @('redirect_uri', 'http://127.0.0.1:9/cb'), @('code_verifier', $verifier))) {
            $pairs.Add([System.Collections.Generic.KeyValuePair[string, string]]::new($pair[0], $pair[1]))
        }
        $token = $http.PostAsync("$Base$PathBase/connect/token", [System.Net.Http.FormUrlEncodedContent]::new($pairs)).GetAwaiter().GetResult()
        if ($token.IsSuccessStatusCode) { $accessToken = ($token.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json).access_token }
    }
}
if ($PassThru) {
    [pscustomobject]@{ StartStatus = [int]$start.StatusCode; ReturnStatus = [int]$ret.StatusCode; WwwAuthenticate = $wwwAuthenticate
        ConsentReached = $consent; AccessToken = $accessToken; UserShown = $user; Alert = $alert
        BodyHead = ([regex]::Replace($body, '<[^>]*>', ' ') -replace '\s+', ' ').Trim().Substring(0, [Math]::Min(300, ([regex]::Replace($body, '<[^>]*>', ' ') -replace '\s+', ' ').Trim().Length)) }
}
