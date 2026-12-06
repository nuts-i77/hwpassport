# Hardware Passport (hwpassport)

[English README](README.md)

**ファームウェアやデバイスの生データからハードウェアの識別情報を集め、Windows・Linux・UEFI のどこで集めても同じ物理マシンとして同じ結果になることを検証するツールです。**

hwpassport は、[TCG Platform Certificate](https://trustedcomputinggroup.org/resource/tcg-platform-certificate-profile/)（PF証明書。マシンの部品構成を TPM に結び付ける証明書）の作成と照合のために作りました。部品の情報は、どの OS から集めても（OS を起動しなくても）同じでなければならず、読めなかった情報を「一致」と取り違えてはいけません。

- **解析は1か所、取得部は3つ。** OS ごとのコードは生のバイト列（SMBIOS テーブル、CPUID、PCI 構成空間、NVMe / ATA の Identify データ、TPM の応答）を取ってくるだけです。解析・正規化・比較は、Windows・Linux・UEFI 版で共通の `no_std` のコアで一度だけ行います。
- **正直な結果。** すべての属性に状態（`present` / `placeholder` / `absent` / `unavailable`）と取得元（例 `smbios:t1@0x07`）を記録します。比較結果は `match` / `mismatch` / `unverifiable` / `placeholder_match` / `no_value` / `only_left/right` を区別し、**取得できなかった値は決して一致扱いしません**。
- **PACCOR 互換の出力。** `export-paccor` は、[PACCOR](https://github.com/nsacyber/paccor) の収集ツールと完全に同じ文字列で部品リストを書き出します。PACCOR で作った証明書を hwpassport のデータで照合でき、その逆もできます。
- **EK 証明書のオフライン処理。** レポートが TPM に結び付けられるかの確認、現場外で入手した EK 証明書の添付、手元の CA 集による EK 証明書チェーンの検証ができます。現場でネットワークは不要です。

> hwpassport は独立したプロジェクトで、Trusted Computing Group・PACCOR プロジェクト・NSA とは関係がなく、それらの承認も受けていません。

## 状況

バージョン 0.11。2台の実機（Intel PTT のミニPC、Infineon の dTPM・NVMe・SATA・Thunderbolt を備えたデスクトップ）で、Windows 10/11・Linux（SystemRescue）・UEFI の結果を突き合わせて確認しています。検証の詳しい記録は [docs/development-notes.ja.md](docs/development-notes.ja.md) にあります。

| 取得対象 | Windows | Linux | UEFI |
|---|---|---|---|
| SMBIOS | `GetSystemFirmwareTable('RSMB')` | `/sys/firmware/dmi/tables` | SMBIOS3 / SMBIOS 構成テーブル |
| CPUID | ✅ | ✅ | ✅ |
| PCI（ID、クラス、DSN、ヘッダタイプ） | cfgmgr32 のプロパティ | sysfs と `config` | `EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL`（構成空間を直接） |
| PCI の VPD（MN / PN / SN） | –（API が無い） | sysfs の `vpd` | –（読まない。下記参照） |
| NVMe Identify | `IOCTL_STORAGE_QUERY_PROPERTY` | `NVME_IOCTL_ADMIN_CMD` | `EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL` |
| ATA IDENTIFY | プロトコル問い合わせ / ATA パススルー / CSMI（Intel RST の RAID） | `SG_IO` の ATA パススルー | `EFI_ATA_PASS_THRU_PROTOCOL` |
| NIC の恒久 MAC | `GetIfTable2` | `ETHTOOL_GPERMADDR` | `EFI_SIMPLE_NETWORK_PROTOCOL`（UEFI ドライバのある NIC のみ） |
| TPM 2.0（EK、EK 証明書） | TBS | `/dev/tpmrm0` | `EFI_TCG2_PROTOCOL` |

既知の制約：

- Windows からは PCI の構成空間を読めないため、ヘッダタイプは `unavailable` になります。また、Windows 10 は PCIe の Device Serial Number を公開しません（Windows 11 は公開します）。
- Intel RST の RAID モードで隠された（リマップされた）NVMe SSD は収集しません。Linux からは見えず、OS 間で突き合わせられないためです。
- UEFI では、ファームウェアのネットワークドライバが無い NIC（多くの Wi-Fi、USB アダプタ）の MAC は `unavailable` になります。
- PCI の VPD（Vital Product Data）は Linux でだけ読みます。Windows には読む API が無く、UEFI 版では読みません。VPD の読み取りで固まるデバイスがあり、Linux のように避けるための一覧（quirk）が UEFI には無いためです。
- EK 証明書チェーンの検証は RSASSA-PSS 署名に対応していません。

## インストール / ビルド

Windows・Linux・UEFI 用のビルド済みファイル（x86_64、コード署名なし）を、SHA-256 のチェックサムと一緒に [Releases](https://github.com/nuts-i77/hwpassport/releases) で配布しています。ソースからビルドする場合は、最近の安定版 Rust を使ってください（1.100 で確認）。

```sh
cargo test
cargo build --release                       # hwpassport（ビルドした OS 用）
```

Linux 用の静的バイナリ（どのディストリビューションでも動作。Windows からクロスビルド可能）:

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release --target x86_64-unknown-linux-musl
```

UEFI アプリ（`hwpassport.efi`。通常のビルドには含まれません）:

```sh
rustup target add x86_64-unknown-uefi
cargo build --release -p hwpassport-uefi --target x86_64-unknown-uefi
```

Windows で GNU ツールチェーンを使う場合、ビルド出力先（`CARGO_TARGET_DIR`）は ASCII 文字だけのパスにしてください。MinGW のリンカーは日本語などを含むパスに書き込めません。

## 使い方

ストレージと PCI の全情報を取るには、管理者（Windows）または root（Linux）で実行します。Windows では SMBIOS・CPUID・PCI の ID・NIC・TPM は一般ユーザーでも取得できます。

```sh
hwpassport capabilities                         # この環境で読める取得元の一覧
hwpassport collect -o windows.json              # レポートを収集
hwpassport diff windows.json linux.json         # 2つのレポートを比較（--all、--json）
hwpassport profile --portable a.json b.json     # 証明書に使える属性の判定
hwpassport dump-smbios -o smbios.bin            # 生 SMBIOS テーブルを保存
hwpassport collect --smbios-dump smbios.bin     # 保存したテーブルを別環境で解析
hwpassport pf-check report.json --ca-dir ca/    # このレポートを TPM に結び付けられるか
hwpassport attach-ek-cert report.json ek.der --ca-dir ca/ -o report-ek.json
hwpassport verify-cert cert.der --ca-dir ca/    # 任意の証明書チェーンを検証
hwpassport export-paccor report.json --paccor-os linux -o components.json --holder-cert-out ek.pem
```

現場での具体的な手順は [dist/検証手順.md](dist/検証手順.md) にあります。

### OS 間の検証

同じマシンでそれぞれの環境から収集し、`diff` で比べます。

| 判定（終了コード） | 意味 |
|---|---|
| `consistent`（0） | 厳格な属性（identity / product / configuration）がすべて一致 |
| `consistent_with_changes`（1） | 厳格な属性は一致。変化してよい属性や OS 依存の属性が変わった（BIOS 更新など） |
| `partially_verified`（1） | 矛盾はないが、片側で読めなかった厳格な属性がある |
| `inconsistent`（1） | 厳格な属性が違う、または片側にしか無い部品がある |

取得部がそもそも読もうとしなかった部品（取得元が `not_implemented`）は、「無い」ではなく「収集していない」と表示します。生 SMBIOS の構造もバイト単位で比べて参考として表示します。OEM 独自のバイトは起動のしかた（完全なシャットダウンか再起動か等）で変わることがありますが、判定には影響しません。

**PCI の ID。** PCI の部品は、バス番号ではなくルートバスからの接続経路（例 `pci[00:1c.0/00.0/02.0/00.0]`）で識別します。ホットプラグ用ブリッジ（Thunderbolt など）の配下のバス番号は OS が割り当てるため、同じデバイスが Windows では `06:00.0`、Linux では `3a:00.0` になることがあるからです。バス番号は OS 依存の属性 `bus_address` として残します。

### UEFI 版

`hwpassport.efi` を USB メモリにコピーし、ファームウェアの起動メニューやブートマネージャから起動します（例：GRUB のメニュー項目に `chainloader /EFI/hwpassport/hwpassport.efi`）。起動した USB に `\hwpassport\uefi-<日付>-<時刻>.json` と SMBIOS ダンプを書き出し、それ以外の場所には書き込みません。レポートは Windows・Linux 版と同じ形式です。

- 署名していないので、収集の間はセキュアブートを無効にするか、その環境に合わせて署名してください。自分の鍵で署名し、その鍵を MOK（Machine Owner Key）として登録して動かす手順を [docs/secure-boot-signing.ja.md](docs/secure-boot-signing.ja.md) に、スクリプトを `tools/secureboot/` に用意しています（実機では未検証）。
- 読み取りの前に、UEFI シェルの `connect -r` と同じく全コントローラにドライバを接続します。高速起動の PC でもストレージのドライバを使えるようにするためです。
- NIC の MAC アドレスには、ファームウェアのネットワークドライバが必要です。たとえば AMI Aptio では「PXE OpROM を起動」を有効にすると、オンボード LAN のドライバが読み込まれます。

### PACCOR 形式への出力

`export-paccor` は、レポートを PACCOR の部品リスト（`paccor certgen --components-json`）に変換します。PACCOR 自身が Windows と Linux で異なる文字列を出す（PCI ブリッジのサブシステム ID、Device Serial Number のバイト順、VPD）ため、合わせる側を `--paccor-os linux|windows`（既定 `linux`）で選びます。完全に再現できない部分は警告として表示します。`--paccor-os linux` では、Linux で読んだ VPD の MN / PN / SN を PACCOR と同じ規則（トリムしない、RV チェックサムの扱いも同じ）で付け足し、VPD が壊れているデバイスは PACCOR と同じく出力しません。PACCOR 2.0r19 と突き合わせ、SMBIOS・PCIe・NVMe・SATA・PLATFORM の文字列が一致し、出力から作った証明書が `paccor validate` に合格することを確認しています。

### EK 証明書のオフライン処理

- `pf-check` は、レポートに EK と、その EK に対応する証明書（`--ca-dir` を付けた場合は信頼できるチェーン）がある場合だけ終了コード 0 を返します。
- Intel PTT などのファームウェア TPM は EK 証明書を保存していません。現場外で入手し、`attach-ek-cert` で添付します。添付は、公開鍵がレポート内の EK と一致する場合だけ受け付け、観測したデータとは分けて保存します。
- `--ca-dir` には CA 証明書のフォルダを指定します。自己署名の証明書だけを信頼の起点とし、CA は内蔵していません。Microsoft の `TrustedTpm.cab` を展開したフォルダもそのまま使えます（2026年11月版の全 2,586 証明書で確認）。
- 対応する署名方式：RSA PKCS#1 v1.5（SHA-256/384/512。SHA-1 は警告付きで受け付け）、ECDSA P-256/P-384/P-521（SHA-256/384/512）。

## レポートの形式

レポートは JSON で、ツールのバージョン、実行環境、取得元ごとの記録（方式・状態・警告・生テーブルの SHA-256）、部品の一覧を含みます。各部品は属性の一覧です。

```json
{ "name": "serial_number", "category": "identity", "state": "present",
  "value": "S6B0NL0W123456A", "source": "linux:nvme:identify_ctrl@0x4" }
```

カテゴリ：`identity`（個体を識別）、`product`（製品を識別）、`configuration`（構成）、`mutable`（ファームウェア版など正当に変わりうる）、`os_dependent`、`dynamic`（証明書には使わない）。

## プライバシー

レポート・SMBIOS ダンプ・PACCOR 出力には、収集したマシンのシリアル番号、UUID、MAC アドレス、EK 証明書が含まれます。取り扱いに注意し、公開の Issue などに添付しないでください。

## ディレクトリ構成

```
crates/core     no_std の解析・正規化・比較・PACCOR 出力・X.509
crates/collect  Windows / Linux の生データ取得
crates/cli      hwpassport コマンド
crates/uefi     UEFI アプリ
dist/           現場での検証手順（英語 / 日本語）
docs/           開発・検証の記録（日本語）
tools/          補助スクリプト（PACCOR 出力の比較、USB の準備、セキュアブート用の署名）
```

## 貢献とセキュリティ

[CONTRIBUTING.md](CONTRIBUTING.md) と [SECURITY.md](SECURITY.md) を参照してください。変更履歴は [CHANGELOG.md](CHANGELOG.md) にあります。

## ライセンス

次のいずれかを選んで利用できます。

- Apache License, Version 2.0（[LICENSE-APACHE](LICENSE-APACHE)）
- MIT ライセンス（[LICENSE-MIT](LICENSE-MIT)）

明示しない限り、このプロジェクトに含めることを意図して提出された貢献は、Apache-2.0 ライセンスの定義に従い、追加の条件なしに上記のデュアルライセンスで提供されるものとします。

第三者の素材については [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) を参照してください。
