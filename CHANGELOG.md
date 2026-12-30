# Changelog

主な変更を [Keep a Changelog](https://keepachangelog.com/ja/1.1.0/) の形式で記録します。

## [Unreleased]

## [0.7.0] - 2026-12-31

### Added

- `consent.enabled: true` の TLS プロキシは、未同意のブラウザーのページ表示と CONNECT に 407、認証情報付きの再要求に 302 を返します。入力だけでは同意は成立しません。同意済み・免除対象の接続元と平文プロキシには認証を求めません。
- [HTTPS の接続エラー時に同意画面を開く拡張機能](tools/consent-extension/README.md)を追加しました。Chromium 系デスクトップブラウザー向けの任意の補助機能です。

### Fixed

- 同意ページへの案内に実際の待受ポートを含め、HTTP/2・HTTP/3 経由で開いた HTTP ページでも同意後に元の URL に戻れるようにしました。ページ表示と明示された要求を判別し、埋め込みやデータ取得への誤転送を減らしました。

### Distribution

- AlmaLinux・Rocky Linux・RHEL 9 / 10 向けの [署名付き DNF リポジトリ](https://kuronekoserver.github.io/kproxy/kproxy.repo) を開設しました。v0.6.0 から x86_64・aarch64 の RPM を提供します。

## [0.6.0] - 2026-12-29

### Added

- `acl.allowed_ports`、`acl.connect_ports`、`socks5.allowed_ports` で単一ポートと範囲を併記できるようにしました（例 `[80, "8000-8099"]`）。

### Changed

- HTTP 転送と CONNECT の宛先ポートの既定値を、25 番を除く全ポートに変更しました。既存の明示的な許可リストと SOCKS5 の既定値は変わりません。CONNECT では HTTPS 以外の TCP 通信も通るため、更新前に許可範囲を確認してください。
- 重複・隣接するポート範囲を起動時にまとめ、個々のポートを展開せずに検索するようにしました。

## [0.5.0] - 2026-12-29

### Added

- Ubuntu 22.04・24.04・26.04・26.10 向けの PPA（`ppa:kuronekoserver/kproxy`）での配布を始めました。
- AlmaLinux・Rocky Linux・RHEL 9 / 10 向けの RPM（x86_64・aarch64）を GitHub Releases の配布物に追加しました。

### Changed

- 同意前にブラウザーで `http://` のサイトを開いた場合、同意後に元のサイトへのリンクを表示し、1秒後に自動で戻るようにしました。

## [0.4.0] - 2026-12-29

### Added

- 利用前に案内ページで利用規約とプライバシーポリシーへの同意を求める設定を追加しました。接続元 IP ごとに同意の期限を管理し、同意と未同意による拒否をアクセスログに記録します。同意前に `http://` のサイトを開いたブラウザーは案内ページへ移動します。既定では無効です。
- 自動 BAN の条件に、指定ドメインへの要求、HTTP 転送でのログイン先への繰り返しの要求、同じ宛先への集中、多数の宛先への接続失敗を追加しました。利用者ごとに判定します。
- 自動 BAN の再発時に期間を上限まで4倍ずつ延ばせるようにしました。再発の判定に使う履歴は再起動後も引き継ぎます。従来の設定では期間は変わりません。
- BAN や接続元の ACL で利用を制限した場合に、HTTP・HTTPS の待受で理由と解除予定、問い合わせ先を日本語・英語で案内します。
- プロキシを使ったまま、CONNECT や SOCKS5 経由でプロキシ自身の案内ページを開けるようにしました。

### Changed

- 案内・エラーページのデザインを変更しました。

## [0.3.1] - 2026-12-24

### Security

- HTTP 転送の接続プールを利用者からの TCP・QUIC 接続ごとに分け、異なる接続間で接続先のソケットを共有しないようにしました。
- HTTP/2 と QUIC の受信バッファ、接続先へのアイドル接続数と保持時間に上限を設けました。
- アクセスログの項目ごとの長さを制限し、接続受付時の繰り返しの拒否を集約します。利用者ごとの日次上限 `limits.per_ip_log_per_day`（既定 `128MB`）を追加しました。
- 自動 BAN を最大10,000件に制限し、手動 BAN を保持したまま期限の近い自動 BAN から入れ替えます。

### Changed

- 接続拒否の集約件数を JSONL の `repeat`、CSV の末尾列、テキスト報告書、管理画面に表示します。新しい JSONL では `&`、`<`、`>` をそのまま記録し、従来の行も引き続き検索・検証できます。
- Linux でログ保存先の空き容量が20%未満のときに警告、5%未満のときにエラーを記録します。
- 自動 BAN の保存を約1秒ごとと正常停止時にまとめました。手動での追加・解除は引き続き操作時に保存します。
- 案内・エラーページに `X-Robots-Tag: noindex, nofollow` を追加しました。

## [0.3.0] - 2026-12-24

### Added

- `server.service_name` と `server.service_description` で案内ページの表示内容を設定できるようにしました。
- `server.terms_url` と `server.privacy_url` で利用規約とプライバシーポリシーのリンクを設定できます。案内ページではアクセスログの説明の直下に、エラーページでは連絡先の下に表示します。`server.terms_url` が空欄の場合は旧設定名の `server.policy_url` を使用します。

### Changed

- 案内ページに有効な接続方式、ログの取り扱い、不正利用の通報方法を表示します。案内とエラーのページを日本語・英語とライト・ダーク表示に対応させました。

## [0.2.0] - 2026-12-24

### Added

- `log.compress` を追加し、確定済みの日次アクセスログを gzip で圧縮できるようにしました。

### Changed

- コンテナイメージを Go 1.27.5 でビルドし、CI で検証するようにしました。

## [0.1.0] - 2026-12-23

### Added

- HTTP/1.1、HTTP/2、HTTP/3 のフォワードプロキシと CONNECT、WebSocket Upgrade、SOCKS5 と SOCKS5 over TLS に対応しました。
- 接続元と宛先の ACL、接続数・要求レート・帯域の制限、自動 BAN を追加しました。
- 日本語の管理画面から、稼働状況、セッション、BAN、アクセスログを確認できます。
- 接続の両端を記録する日次 JSONL ログ、SHA-256 ハッシュチェーンの検証、CSV とテキストへの出力に対応しました。
- Linux amd64・arm64 用の tar.gz と .deb、SHA256SUMS、GitHub のビルド証明を配布する仕組みを追加しました。

### Fixed

- HTTP/1.1 CONNECT でクライアントが送信を終えた後も、上流からの最後の応答を受信できるようにしました。
- 接続受付時に拒否された通信でも、送信元と受付側の IP・ポート、拒否理由がログに残るようにしました。
- クライアント側が先に終了したトンネルは、双方向にデータを中継していれば `OK`、片方向でも中継量が 0 バイトなら `CLIENT_CLOSED` と記録するようにしました。TLS の終了通知が届くタイミングで判定が変わる問題を修正しました。
- SOCKS5 の未対応コマンドへの拒否応答が TCP リセットで失われないようにしました。

[Unreleased]: https://github.com/KuronekoServer/kproxy/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/KuronekoServer/kproxy/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/KuronekoServer/kproxy/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/KuronekoServer/kproxy/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/KuronekoServer/kproxy/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/KuronekoServer/kproxy/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/KuronekoServer/kproxy/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/KuronekoServer/kproxy/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/KuronekoServer/kproxy/releases/tag/v0.1.0
