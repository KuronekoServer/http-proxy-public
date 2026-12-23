# Changelog

主な変更を [Keep a Changelog](https://keepachangelog.com/ja/1.1.0/) の形式で記録します。

## [Unreleased]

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

[Unreleased]: https://github.com/KuronekoServer/http-proxy-public/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/KuronekoServer/http-proxy-public/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/KuronekoServer/http-proxy-public/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/KuronekoServer/http-proxy-public/releases/tag/v0.1.0
