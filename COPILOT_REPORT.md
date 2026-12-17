# 作業報告（#315・#316）

ブランチ `feature/315-316-core-security`。コミットは 2 つ（#315、#316）。push・PR・Issue への書き込みはしていない。

## やったこと
- `VehicleVision.PleasanterTools.Core.Security` 0.7.0 を、評価部品（AccessRules）とラッパー本体へ直接参照として追加。ロックファイル 6 件を更新。
  SessionLink は Core.* に依存しておらず、ダウングレード警告は出ない（ビルド警告 0）。
- ライセンス関係: `LICENSING.md`（`core=on` の例外の節）、`LICENSE-COMMERCIAL.md`（`core-terms=on`）、`NOTICE`、`ThirdPartyNotices.txt`（第三者の対象外の記述）、
  `scripts/package.ps1`（同梱 DLL の検査に Core.Security.dll）。`dependency-review.yml` は Core.Security が既に許可済みのため変更なし。
- #315: `AccessEvaluator` の照合を Core の `AccessEvaluator.Evaluate` へ委譲。突き合わせ試験（参照実装 `ReferenceAccessEvaluator`、
  乱数 4000 規則 × 12 利用者 = 48000 件、部署・テナントの網羅、入れ子グループ）を追加。全ての `AccessReason` が出現することも確認。
- #316: `WindowsLoginNameRules.Resolve` を Core の `WindowsLoginResolver.Resolve` へ委譲。`windows_*` → 既存の日本語分類の写し（`FailureClassification`）。
  突き合わせ試験（網羅 8000 件超 + 乱数 20000 件）と、Core の理由定数を全列挙する写しの漏れ検出の試験を追加。
- 文書: リリースノート（次の版）、アーキテクチャ方針、開発ガイドの記述を更新。

## 決めた点と理由
- **#315 で自前に残したもの**: Core で表せないテナント管理者・グループ管理者の規則、`GroupHierarchy` による入れ子の展開、`AccessReason` の細かい分類、`AccessRulesOptions`。
  Core は拒否の理由が `access_denied_by_rule` の 1 つだけなので、細かい分類（テナント／利用者／部署／グループ）を保つため、種類ごとに規則を 1 種類だけ入れた Core の評価を、既存の順序で呼び分ける。
  管理者の規則だけが許可にあるとき、Core は「許可が空＝制限なし」で通すため、その場合は一致なしとして扱う（コメントあり）。
- 部署の `> 0` は Core と同じなので差なし。ID は int → long へ変換して渡す。
- #316 の未知の理由コードは、安全側の「認証されていない」へ落とす（試験が漏れを検出する）。
- ラッパー側の `WindowsLoginIdFormat` 列挙は設定の読み込み・検証で使うため残し、Core の列挙へ写す。

## Core と結果が違う入力
見つからなかった（付け替え前の参照実装との突き合わせで、評価器・Windows の規則とも差なし）。

## 検証と結果
- `dotnet build -c Release`: 警告 0、エラー 0
- `dotnet test -c Release`: ApiKeyIssuer.Tests 73 合格 / Tests 716 合格・13 スキップ（LDAP の統合試験など、既存のスキップ）、失敗 0
- `node scripts/markdownlint.mjs`: 54 ファイル、0 エラー
- `bash scripts/reference-isolation-check.sh`: 成功
- publish 出力に `VehicleVision.PleasanterTools.Core.Security.dll` が入ることを確認（一時出力は削除済み）

## 確かめていないこと
- 実機（Windows 認証・Pleasanter・DB）での動作。自動試験のみ。
- 一括発行ツールの出力の変化は、既存の CLI 試験が通ることで確認したのみ（実 DB では未確認）。
- 配布 ZIP の作成（`scripts/package.ps1` の実行）は行っていない。検査リストへの追加のみ。
- `LICENSING.md` の Core の例外の節の文面は、SessionLink の節を参考に書いたもので、法務の確認はしていない（Core の LICENSING.md の条件は AGPL／商用のデュアル）。

## 迷った点
- Core.Security をラッパー本体にも直接参照として足した（AccessRules 経由でも届くが、Windows の規則を本体が直接使うため）。
- 付け替えで一時的に PowerShell で `AccessEvaluator.cs` と `NOTICE` を書き換えたが、内容は意図どおりに確認済み（改行・BOM は元のまま）。
