// Package scan はスキャンツールをコンテナで実行し、結果を正規化して保存する。
package scan

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

// 検出の種別。要件定義書 v3 の MVP 必須機能（SAST、SCA、IaC、Secrets）に対応する。
const (
	CategorySAST    = "sast"
	CategorySCA     = "sca"
	CategoryIaC     = "iac"
	CategorySecrets = "secrets"
)

// コンテナ内のマウント先。
const (
	mountSource = "/src"   // スキャン対象（読み取り専用）
	mountOut    = "/out"   // ツールの出力
	mountRules  = "/rules" // 同梱ルールと設定（読み取り専用）
	mountCache  = "/cache" // Trivy の脆弱性DB
)

// Tool はスキャンツール1つの定義。
type Tool struct {
	Name     string
	Category string
	// OutFile は /out 配下にツールが書く結果ファイル名。
	OutFile string
	// Env はコンテナに渡す環境変数。テレメトリーや更新確認を止めるものを含む。
	Env []string
	// Entrypoint はコンテナで起動するコマンド。イメージ既定のエントリポイントに頼らず明示する。
	Entrypoint string
	// Args はイメージ名の後ろに続く引数。
	Args []string
	// OKExitCodes は正常終了とみなす終了コード。
	OKExitCodes []int
	// NeedsCache は Trivy の DB キャッシュをマウントするか。
	NeedsCache bool
	// NoSource が true なら、スキャン対象をマウントしない（SBOM の照合は、コードを読まない。Issue #76）。
	NoSource bool
}

// SBOMFile は、SCA のタスクの出力先に残す SBOM（CycloneDX 形式）のファイル名（Issue #76）。
const SBOMFile = "sbom.cdx.json"

// SBOMTool は、スキャン対象から SBOM を作る Trivy の定義（Issue #76）。
//
// SCA は2段階で動かす。まずこの定義でコードから SBOM（依存ライブラリの一覧）を作り、次に Tools の trivy で
// SBOM と脆弱性 DB を照合する。再照合では1段階目を飛ばし、元のスキャンの SBOM を使う。どちらも同じ照合を通るので、
// 全体のスキャンと再照合で結果がずれない（検証では、直接のスキャンと SBOM 経由の結果が一致した）。
func SBOMTool() Tool {
	return Tool{
		Name:       "trivy",
		Category:   CategorySCA,
		OutFile:    SBOMFile,
		Env:        []string{"HOME=/tmp"},
		Entrypoint: "trivy",
		Args: []string{
			"fs",
			"--cache-dir", mountCache,
			"--skip-db-update", "--skip-java-db-update", "--skip-check-update",
			"--offline-scan", "--skip-version-check", "--disable-telemetry",
			"--format", "cyclonedx", "--output", mountOut + "/" + SBOMFile,
			"--quiet",
			mountSource,
		},
		OKExitCodes: []int{0},
		NeedsCache:  true,
	}
}

// Tools はスキャンで実行するツールを順に返す。
//
// 各ツールには運営元への送信（テレメトリー、更新確認、結果のアップロード）を止めるオプションを重ねて付ける。
// コンテナは --network none で動かすため通信はそもそもできないが、ツール側でも止める（CLAUDE.md「制約事項」）。
//
// スキャン対象の /src 直下はアプリが作るディレクトリ（u<アップロードID>）だけになる。
// 取り込んだファイルが /src 直下にツールの設定ファイル（.checkov.yaml、.gitleaks.toml など）を置いて
// ツールの挙動を変えることはできない。
func Tools() []Tool {
	return []Tool{
		{
			Name:     "semgrep",
			Category: CategorySAST,
			OutFile:  "semgrep.json",
			Env: []string{
				"HOME=/tmp",
				"SEMGREP_SEND_METRICS=off",
				"SEMGREP_ENABLE_VERSION_CHECK=0",
			},
			// --config にはローカルに同梱したルールだけを使う。auto やレジストリは使わない。
			Entrypoint: "semgrep",
			Args: []string{
				"scan",
				"--config", mountRules + "/semgrep",
				"--metrics=off", "--disable-version-check",
				"--json", "--output", mountOut + "/semgrep.json",
				"--quiet",
				mountSource,
			},
			OKExitCodes: []int{0, 1},
		},
		{
			Name:     "trivy",
			Category: CategorySCA,
			OutFile:  "trivy.json",
			Env:      []string{"HOME=/tmp"},
			// --skip-version-check と --disable-telemetry は両方必要（片方だけでは check.trivy.dev への通信が残る）。
			// secret と misconfig は Gitleaks と Checkov に任せるため、vuln だけを有効にする。
			// 出力先に置いた SBOM（SBOMTool が作るか、再照合では元のスキャンから写す）を脆弱性 DB と照合する（Issue #76）。
			// コードは読まないので、スキャン対象をマウントしない。sbom には --skip-check-update が無い（設定ミスの検査をしないため）。
			Entrypoint: "trivy",
			Args: []string{
				"sbom",
				"--scanners", "vuln",
				"--cache-dir", mountCache,
				"--skip-db-update", "--skip-java-db-update",
				"--offline-scan", "--skip-version-check", "--disable-telemetry",
				"--format", "json", "--output", mountOut + "/trivy.json",
				"--quiet",
				mountOut + "/" + SBOMFile,
			},
			OKExitCodes: []int{0},
			NeedsCache:  true,
			NoSource:    true,
		},
		{
			Name:     "gitleaks",
			Category: CategorySecrets,
			OutFile:  "gitleaks.json",
			Env:      []string{"HOME=/tmp"},
			// --redact で生出力にもシークレット値を残さない（要件定義書 v3「ログのマスキング」）。
			// --config を明示し、対象側の .gitleaks.toml でルールを弱められないようにする。
			Entrypoint: "gitleaks",
			Args: []string{
				"dir",
				"--config", mountRules + "/gitleaks.toml",
				"--gitleaks-ignore-path", mountRules,
				"--redact",
				"--report-format", "json", "--report-path", mountOut + "/gitleaks.json",
				"--exit-code", "0",
				"--no-banner", "--log-level", "warn",
				mountSource,
			},
			OKExitCodes: []int{0},
		},
		{
			Name:     "checkov",
			Category: CategoryIaC,
			OutFile:  "results_json.json",
			Env: []string{
				"HOME=/tmp",
				"BC_SKIP_MAPPING=TRUE",
				"CKV_SKIP_PACKAGE_UPDATE_CHECK=true",
				"CKV_GITHUB_CONFIG_FETCH_DATA=false",
				"CKV_GITLAB_CONFIG_FETCH_DATA=false",
				"CKV_VALIDATE_SECRETS=false",
			},
			// helm、kustomize、SCA は外部コマンドの実行や通信をするため、フレームワークを明示して除く。
			Entrypoint: "checkov",
			Args: []string{
				"-d", mountSource,
				"--framework", "terraform", "cloudformation", "kubernetes", "dockerfile", "github_actions", "serverless",
				"--skip-download",
				"--soft-fail",
				"-o", "json", "--output-file-path", mountOut,
				"--quiet", "--compact",
			},
			OKExitCodes: []int{0, 1},
		},
	}
}

//go:embed images.json
var imagesJSON []byte

type imageEntry struct {
	Version string `json:"version"`
	Ref     string `json:"ref"`
}

// Images はツール名からイメージ参照（digest つき）を返す。レポートの PDF 変換に使う Marp CLI（ImageMarp）も含む。
func Images() (map[string]string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(imagesJSON, &raw); err != nil {
		return nil, fmt.Errorf("parse images.json: %w", err)
	}
	names := []string{ImageMarp}
	for _, t := range Tools() {
		names = append(names, t.Name)
	}
	out := map[string]string{}
	for _, name := range names {
		v, ok := raw[name]
		if !ok {
			return nil, fmt.Errorf("images.json: %s が無い", name)
		}
		var e imageEntry
		if err := json.Unmarshal(v, &e); err != nil {
			return nil, fmt.Errorf("images.json: %s: %w", name, err)
		}
		out[name] = e.Ref
	}
	return out, nil
}
