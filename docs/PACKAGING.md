# kproxy の Ubuntu PPA 配布

現在は公開準備中です。`ppa:OWNER/kproxy` の `OWNER` と PPA 名は例です。実際の宛先は GitHub の `LAUNCHPAD_PPA` で設定します。

## 配布の流れ

1. PR と push のたびに [Ubuntu package](../.github/workflows/deb.yml) が Ubuntu ランナーの系列向けに署名なしのソースパッケージを作ります。`.dsc` を展開してバイナリをビルドし、lintian、インストール、サービスの状態、削除時のログ保全を検査します。
2. リリース担当者が検証済みのコミットに `v0.1.0` 形式のタグを付けて push すると、[Release Ubuntu PPA](../.github/workflows/release-ppa.yml) が全系列のソースを作成します。タグのワークフローと通常の CI は独立して動くため、タグを付ける前に対象コミットの CI 結果を確認してください。
3. GitHub Actions は一時的な `GNUPGHOME` で各系列の `.dsc`、`.buildinfo`、`_source.changes` を `debsign` で署名し、すべての署名が済んでから `dput` で送信します。終了時にエージェントを停止して鍵ディレクトリを削除します。
4. Launchpad が署名と権限を検査し、系列・アーキテクチャごとにソースから `.deb` をビルドして公開します。送信成功後も、受理メール、PPA の **View package details**、ビルドログと **Published** 表示を確認します。

## 対象系列と Go

2026 年 12 月 22 日時点の[標準サポート](https://ubuntu.com/about/release-cycle)を対象とします。[26.10 のリリース](https://lists.ubuntu.com/archives/ubuntu-announce/2026-October/000330.html)を含み、ESM 専用、サポート終了、開発中の系列は除きます。既定の一覧は [build-source.sh](../packaging/ppa/build-source.sh) 冒頭の `default_series` だけで管理します。

| Ubuntu | 系列 | 標準の golang-go | ビルド用 golang-1.27-go の取得先 |
| --- | --- | --- | --- |
| 22.04 LTS | jammy | 1.18 | golang-backports |
| 24.04 LTS | noble | 1.22 | golang-backports |
| 26.04 LTS | resolute | 1.26 | golang-backports |
| 26.10 | stonking | 1.27 | Ubuntu アーカイブ |

[Ubuntu の Go 一覧](https://ubuntu.com/developers/docs/reference/availability/go/)と[パッケージ検索](https://packages.ubuntu.com/search?keywords=golang)を参照してください。標準のメタパッケージとは別に、[Jammy](https://packages.ubuntu.com/jammy/golang-1.26-go)、[Noble](https://packages.ubuntu.com/noble-updates/golang-1.26-go)、[Resolute](https://packages.ubuntu.com/resolute-updates/golang-1.26-go) にも 1.26 系があります。ただし確認できた 1.26.8 は `go.mod` の下限 1.26.12 を満たしません。

`go.mod` は **1.26.12 を維持**します。ビルドには現行安定系列の **`golang-1.27-go (>= 1.27.0)`** を単独で指定し、APT が選んだ最新候補を `/usr/lib/go-1.27/bin/go` から実行します。Launchpad の依存解決で代替候補に頼らず、古い `/usr/bin/go` も使いません。通常の CI と govulncheck は `setup-go` の `stable`、`check-latest: true` を使います。新しい安定系列への更新時は `debian/control`、`debian/rules`、`deb.yml`、この手順を一緒に更新します。

**公開前の確認事項**　[Backports PPA](https://launchpad.net/~longsleep/+archive/ubuntu/golang-backports) の全系列・全アーキテクチャの現在の候補は未確認です。上表の LTS の取得先は[公開されている導入例](https://linuxcapable.com/how-to-install-golang-on-ubuntu-linux/)に基づく想定です。PPA の **View package details** で系列ごとに `golang-1.27` のバイナリを確認し、下記の `apt-cache policy` で候補があることを確認してください。候補がない場合はその系列のビルド依存を解決できません。標準アーカイブで足りる Stonking ではテスト機に Backports を追加する必要はありません。

## Launchpad の初回設定

1. [Launchpad](https://launchpad.net/) に Ubuntu One でログインし、個人アカウントを有効にします。アップロード担当者のメールアドレスに `mirrors@krnk.org` を登録し、確認メールのリンクで認証します。チーム所有なら担当者にそのチームのアップロード権限を付与します。
2. 別途用意するアップロード専用 OpenPGP 鍵の UID は `KuronekoServer <mirrors@krnk.org>` とします。署名と確認メールの復号ができる鍵を使います。公開鍵だけを `gpg --keyserver hkps://keyserver.ubuntu.com --send-keys "$FINGERPRINT"` で登録します。
3. [OpenPGP keys](https://launchpad.net/~/+editpgpkeys) で完全なフィンガープリントを入力して **Import Key** を実行します。Launchpad から届く暗号化メールを手元で復号し、本文の確認リンクを開いて承認します。鍵が登録済みと表示されることを確認し、アカウントで求められる場合は [Ubuntu Code of Conduct](https://ubuntu.com/project/docs/contributors/setup/sign-ubuntu-code-of-conduct/) に署名します。[鍵登録の公式手順](https://ubuntu.com/docs/launchpad/user/how-to/import-openpgp-key/)
4. 所有者のプロフィールで **Create a new PPA** を開き、公開 PPA を作成します。所有者名と PPA 名を控えます。対象アーキテクチャを確認し、arm64 などが必要な場合は PPA の設定で有効にします。APT 用アーカイブ署名鍵は Launchpad が管理します。
5. PPA の **Edit PPA dependencies** で所有者 `longsleep`、PPA `golang-backports` を選択し、依存先に追加して保存します。対象 LTS のビルダーが利用します。kproxy の利用者にはこの追加は不要です。[PPA の依存関係とバージョン](https://ubuntu.com/docs/launchpad/user/reference/packaging/ppas/building-a-source-package/)

## GitHub の設定とリリース

リポジトリの **Settings → Secrets and variables → Actions** で次の3項目を登録します。タグの作成権限は信頼できるリリース担当者に限定します。

| 種別 | 名前 | 値 |
| --- | --- | --- |
| Repository secret | `PPA_GPG_PRIVATE_KEY` | 登録したアップロード鍵1本のパスフレーズ保護された ASCII armor 形式の秘密鍵。改行とヘッダーを含む |
| Repository secret | `PPA_GPG_PASSPHRASE` | その鍵のパスフレーズ |
| Repository variable | `LAUNCHPAD_PPA` | 実際の `ppa:OWNER/kproxy` |

秘密鍵はファイルやログに出さず、GitHub CLI を使う場合は `gpg --armor --export-secret-keys "$FINGERPRINT" | gh secret set PPA_GPG_PRIVATE_KEY` で渡せます。パスフレーズは `gh secret set PPA_GPG_PASSPHRASE` の非表示入力で登録します。いずれかが空の場合は Actions に notice が出て、アップロードジョブはスキップされます。

公開時は README の宛先を確定し、`debian/changelog` の先頭を今回の変更内容と日付に更新します。バージョンは数字3組に限定します。例として検証済みのコミットで次を実行します。

```sh
git tag -s v0.1.0 -m 'kproxy 0.1.0'
git push origin refs/tags/v0.1.0
```

タグの署名には通常の Git 署名設定を使います。初回の Noble 向けソース版は `0.1.0-0ppa1~noble1`、インストール後の表示は `kproxy 0.1.0` です。公開後は新しい Ubuntu 環境で [README の apt 手順](../README.md) を試し、`apt-cache policy kproxy` と `kproxy version` を照合してください。

## Ubuntu でのローカル検証

systemd が動く使い捨ての Ubuntu で、対象コミットを新規チェックアウトして実行します。スクリプトが読むのは Git の `HEAD`（または `--ref` で指定したタグ・コミット）です。未コミットの変更は含みません。

```bash
set -euo pipefail
source /etc/os-release
sudo apt-get update
sudo apt-get install -y software-properties-common
if [[ $VERSION_CODENAME != stonking ]]; then
  sudo add-apt-repository -y ppa:longsleep/golang-backports
fi
sudo apt-get update
apt-cache policy golang-1.27-go
sudo apt-get install -y build-essential debhelper golang-1.27-go lintian man-db tzdata
export PATH="/usr/lib/go-1.27/bin:$PATH"
go version
bash packaging/ppa/build-source.sh 0.1.0 "$VERSION_CODENAME"
cd dist/ppa
base="kproxy_0.1.0-0ppa1~${VERSION_CODENAME}1"
arch=$(dpkg --print-architecture)
dpkg-source -x "$base.dsc" source
(cd source && dpkg-buildpackage -b -us -uc)
lintian --fail-on error "${base}_source.changes" "${base}_${arch}.changes"
sudo apt-get install -y "./${base}_${arch}.deb"
kproxy version
systemd-analyze verify kproxy.service
test "$(systemctl is-enabled kproxy)" = disabled
test "$(systemctl is-active kproxy)" = inactive
sudo -u kproxy kproxy logs verify -config /etc/kproxy/config.yaml
```

ソース準備時に `git archive` から一時展開し、`go mod vendor` で依存を取得します。全系列で同一の `kproxy_0.1.0.orig.tar.gz` に `vendor/` を含め、`debian/` は系列別に分けます。依存の更新時には `vendor/modules.txt` と各 LICENSE・NOTICE を照合し、`debian/copyright` を更新してください。バイナリビルドとテストは `GOPROXY=off`、`GOTOOLCHAIN=local`、`-mod=vendor` で実行します。lintian の override はありません。

系列を省略すると全系列、`--ref v0.1.0` で特定のタグ、`--revision 2` で `0ppa2` を指定できます。手動で署名する場合だけ `devscripts` と `gnupg` を導入して `--keyid "$FINGERPRINT"` を追加します。さらに `dput` を導入して `--upload "$LAUNCHPAD_PPA"` を明示した場合に送信します。受理済みの版は再利用できません。同一 upstream 版での再送では元の orig と SHA-256 が一致することを確認し、異なる場合は upstream 版を上げてください。

## サービスと証跡

`/etc/kproxy/config.yaml` は dpkg の conffile です。サービスは初回インストールでは起動も有効化もしません。更新時には稼働中の場合だけ再起動します。Jammy を含めて共通に使える `adduser --system --group` で専用アカウントを作ります。TLS を有効にするときは `/etc/kproxy/cert.pem` と `/etc/kproxy/key.pem` を用意し、秘密鍵の読み取りを root と kproxy グループに限定してください。

`/var/log/kproxy` と `/var/lib/kproxy` は `kproxy:kproxy`、モード `0750` です。`apt remove kproxy` では設定、アクセスログ、監査ログ、BAN を保持します。**`apt purge kproxy` は両ディレクトリの内容をすべて削除します。** 証跡を退避してから実行してください。稼働中のログの自動削除は別途 `log.retention_days` に従います。詳細は [ログ運用ガイド](LOGGING.md) を参照してください。
