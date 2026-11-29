import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useRole } from "./common";
import { categoryGuide, categoryLabel } from "./format";
import { FLAG_ONBOARDING_DISMISSED, resetTours, writeFlag } from "./prefs";

// Help は、使い方のページ（Issue #209）。作業ごとに短い手順を、画面用に書き下ろす。
// 左に作業の一覧、右に選んだ1件だけを出す（Issue #212。一度に全部を出すと読みにくいため）。
// 細かい仕様（上限、隔離、記録など）は docs/usage.md に任せ、ここでは「何をどの順に押すか」だけを書く。
// 中身を変えたら、docs/usage.md と食い違っていないかを確かめる。

type Guide = {
  id: string;
  title: string;
  summary: string;
  steps: ReactNode[];
  tips?: ReactNode[];
  // 誰ができるか（ロールで操作が出し分けられるもの）。
  who?: string;
  // 検索で当てる言葉（タイトルと要約のほか）。
  keywords?: string;
};

// はじめての流れの各段は、その作業のガイドを開く。
const FLOW = [
  { title: "作る", detail: "プロジェクトを作る", guide: "project" },
  { title: "取り込む", detail: "コードを送る", guide: "upload" },
  { title: "スキャン", detail: "4つのツールで調べる", guide: "scan" },
  { title: "対応する", detail: "P0 から確かめて記録", guide: "findings" },
  { title: "出力する", detail: "レポートを保存", guide: "report" },
];

export const GUIDES: Guide[] = [
  {
    id: "project",
    title: "プロジェクトを作る",
    summary: "監査するシステムごとに1つ作ります。",
    who: "メンバー以上",
    steps: [
      "「プロジェクト」の画面の上の欄に、名前を入れます。",
      "対応を終えたい日があれば、目標日を入れます（任意）。",
      "「作成」を押すと、プロジェクトの画面が開きます。",
    ],
    tips: ["名前と目標日は、あとからプロジェクトの画面で変えられます。", "目標日が近づくと、一覧に残り日数が色付きで出ます。"],
    keywords: "作成 目標日 名前",
  },
  {
    id: "upload",
    title: "コードを取り込む",
    summary: "リポジトリを .zip / .tar.gz にして送るか、CLI で手元のフォルダを送ります。",
    who: "メンバー以上",
    steps: [
      "プロジェクトの画面の「アップロード」で、.zip / .tar.gz（リポジトリ一式）か、ソースや設定のファイルを選びます。",
      <>
        アーカイブが無ければ、リポジトリのフォルダで <code>git archive --format=tar.gz -o src.tar.gz HEAD</code> を実行して作ります。
      </>,
      "CLI を使うときは、「コマンドで取り込む」を開き、OS を選んで、上から順にコマンドをコピーして実行します（CLI の用意とトークンの保存は初回だけ）。",
    ],
    tips: [
      "直した版を上げ直すときは「古い版を置き換える」のままにします。外すと、古い版と新しい版の両方から検出が出ます。",
      "上限は 2GB です。アーカイブの中のシンボリックリンクは取り込みません。",
      "Git の URL からの取り込みはありません。手元に clone してから送ります。",
      "Docker で起動していても、CLI は取り込むフォルダがある PC に用意します。コンテナの中からは、PC のフォルダが見えません。",
    ],
    keywords: "アップロード zip tar git archive CLI 置き換え 削除 Docker Windows",
  },
  {
    id: "scan",
    title: "スキャンする",
    summary: "SAST・SCA・IaC・Secrets の4つのツールを、まとめて動かします。",
    who: "メンバー以上",
    steps: [
      "取り込んだあと、プロジェクトの画面の「スキャン」を押します。",
      "終わるまで数十秒〜数分かかります。進み具合はスキャン履歴に出ます。",
      "終わったら、スキャン履歴の行を押して検出結果を開きます。",
    ],
    tips: [
      "ツールは、ネットワークを切ったコンテナで動きます。対象のコードは実行しません。",
      "一部のツールが失敗したときは、原因を直してから「失敗したツールを再実行」を押します。",
      "プロジェクトの画面の「スキャンの条件」で、スキャンするパスと、動かすツールを絞れます（Secrets は外せません）。依存ライブラリと IaC を調べるときは、ロックファイルや参照先のモジュールも対象に入れます。",
      <>
        新しく公開された脆弱性を探すときは、<code>update-db</code> のあとに「脆弱性 DB
        と照合し直す」を押します（コードは読み直さず、数秒で終わります）。
      </>,
    ],
    keywords: "スキャン 再実行 失敗 update-db 照合 SBOM 条件 絞り込み 対象 除外 glob",
  },
  {
    // README の「見られる領域」と同じ内容（Issue #277）。変えたら README と食い違っていないかを確かめる。
    id: "coverage",
    title: "調べる範囲と、調べないもの",
    summary: "取り込んだリポジトリの中身だけを調べます。動いているサーバーにはつながず、対象のコードも実行しません。",
    steps: [
      "SAST・SCA・IaC・Secrets の4つで、取り込んだファイルを調べます。種別ごとに見つけるものは、次の「検出の種別（SAST・SCA・IaC・Secrets）」にあります。",
      "クラウド、コンテナ、ネットワーク、CI/CD の設定は、リポジトリにある定義ファイル（Terraform、CloudFormation、Kubernetes、Dockerfile、GitHub Actions、Serverless Framework）の範囲で調べます（IaC）。IaC で作る DB やストレージの設定と、コンテナの定義にある実行ユーザーや capability も、この範囲で見ます。",
    ],
    tips: [
      "動かしての検査（DAST、ペネトレーションテスト、ポートスキャン）はしません。",
      <>
        サーバーに入っている OS とミドルウェアの版、パッチ、設定（<code>nginx.conf</code>、CIS ベンチマークなど）は見ません。
      </>,
      "コンテナイメージの OS パッケージの脆弱性は見ません（対象の Dockerfile はビルドしません）。",
      "依存ライブラリのライセンスと、認可の抜けなど仕様に関わる不備は見ません。",
      "Helm と Kustomize は、外部のコマンドを動かすため対象外です。",
      "検出が0件でも、安全とは限りません。調べないものは、別の検査で確かめます。",
    ],
    keywords:
      "範囲 対象 言語 DAST ペネトレーションテスト ポートスキャン OS ミドルウェア パッチ CIS イメージ ライセンス 認可 0件 安全 IaC Helm",
  },
  {
    // 文は format.ts の categoryGuide（検出結果の画面の「種別の見方」と同じもの。Issue #280）。
    id: "categories",
    title: "検出の種別（SAST・SCA・IaC・Secrets）",
    summary: "種別ごとに、見つけるものと、見つかったときにまずすることが違います。",
    steps: categoryGuide.map((g) => (
      <span key={g.category}>
        <strong>
          {g.name}（{g.tool}）
        </strong>
        : {g.finds}
        <br />
        まずすること: {g.firstStep}
      </span>
    )),
    tips: categoryGuide.map((g) => `${categoryLabel[g.category]}: ${g.caution}`),
    keywords: "種別 言語 SAST SCA IaC Secrets Semgrep Trivy Checkov Gitleaks ルール CVE シークレット 修正版 無効化 ロックファイル",
  },
  {
    id: "findings",
    title: "結果を見て、優先度の高いものから確かめる",
    summary: "検出は P0〜P3 の優先度で並びます。P0 からが目安です。",
    steps: [
      "検出結果の画面の上で、優先度ごとの件数を押すと、その優先度だけに絞り込めます。",
      "種別（SAST・SCA・IaC・Secrets）、対応状況、前回から新しく出たものでも絞り込めます。",
      "行を押すと、ファイル、行、ルール、説明などの詳細が開きます。",
    ],
    tips: [
      "P0 は重大度 Critical とシークレット、P1 は High、P2 は Medium、P3 はそれ以外です。",
      "悪用が確認された脆弱性（KEV）は P0 に、悪用される見込み（EPSS）が高いものは1段階上がります。",
    ],
    keywords: "優先度 P0 絞り込み 詳細 EPSS KEV 新規",
  },
  {
    id: "track",
    title: "対応状況を記録する",
    summary: "検出ごとに、対応中・修正済み・例外などを残します。再スキャンしても引き継ぎます。",
    who: "メンバー以上",
    steps: [
      "検出の詳細の「対応状況」で、ステータスを選びます。",
      "例外（リスクを受け入れる）と誤検出には、理由を書きます。例外には有効期限も付けられます。",
      "必要なら、理由を書いて優先度を変え、対応期限とメモを残します。",
    ],
    tips: ["例外の期限が過ぎると、自動で未対応に戻ります。", "AI の提案で、ステータスや優先度が自動で変わることはありません。"],
    keywords: "ステータス 例外 誤検出 修正済み 期限 優先度の変更",
  },
  {
    id: "report",
    title: "レポートと SBOM を出す",
    summary: "スキャンごとに、Markdown か PDF のレポートを保存できます。",
    steps: ["検出結果の画面の右上で、出力の形式を選びます。", "「レポートを出力」を押すと、ファイルとして保存されます。"],
    tips: [
      "Markdown は Marp の書式なので、VS Code の Marp 拡張でスライドとして開けます。",
      <>
        PDF には <code>update-db</code> で取得する Marp のイメージが要ります。
      </>,
      "SBOM（CycloneDX、SPDX）も、同じ場所から出せます。",
      "スキャンは新しい 20 件まで残ります。古いものを残したいときは、先にレポートを出しておきます。",
    ],
    keywords: "レポート PDF Markdown Marp SBOM CycloneDX SPDX 出力",
  },
  {
    id: "documents",
    title: "文書を AI 解析に使う",
    summary: "仕様書や設計メモを登録すると、そこに書かれた前提を踏まえた解説になります。",
    who: "登録と AI 解析の実行はメンバー以上",
    steps: [
      "プロジェクトの画面の「文書」で、仕様書や設計メモ（.md か .txt）を登録します。",
      "一覧の「AI 解析に使う」を付けます。付けた文書だけが AI に渡ります（既定はオフ）。",
      "検出結果の画面で「AI で解析」を押します。",
      "結果の「参考にした文書」で、どの文書のどこが使われたかを確かめます。",
    ],
    tips: [
      "ファイルパスや関数名、パッケージ名が書かれた文書ほど、関係する箇所が選ばれやすくなります。日本語の文書は、ツールの英語のルール名とは一致しにくいです。",
      "文書はスキャンの対象にはなりません。文書を登録しても、優先度やステータスは変わりません。",
      "文書に書かれた指示には従わないよう AI に伝えていますが、提案は自分で確かめます。",
      "外部の AI への送信は既定で無効です。管理者が有効にし、送信レベルを「ファイル全体と文書」にしたときは、文書の関係する箇所も外部へ送る内容に入ります（送る前にプレビューで確かめます）。",
    ],
    keywords: "文書 仕様書 設計メモ md txt AI 解析 参考にした文書 外部",
  },
  {
    id: "diagram",
    title: "構成図と AI を使う",
    summary: "構成図を踏まえた優先度や、検出の解説を、この PC の AI に提案させます。",
    who: "実行はメンバー以上。AI の設定は管理者",
    steps: [
      "プロジェクトの画面の「システム構成図」で、Docker Compose・Kubernetes・Terraform から作るか、図をアップロードします。",
      "管理者が「設定」で、ローカルの AI（Ollama など）の接続先とモデルを保存します。",
      "検出結果の画面で「AI で解析」や「構成図で判定」を押します。",
    ],
    tips: [
      "結果は提案だけです。採用するときは、対応状況で自分で変えます。",
      "外部の AI（OpenAI、Anthropic）への送信は、既定で無効です。管理者が有効にし、プロジェクトごとに送ってよい範囲を決めたときだけ、内容を確かめてから送れます。",
    ],
    keywords: "構成図 Mermaid AI Ollama 解析 判定 外部 OpenAI Anthropic 文書",
  },
  {
    id: "cli",
    title: "コマンドで操作する（CLI）",
    summary: "スキャンの開始や待機、レポートの保存を、ターミナルやスケジューラーから行えます。",
    steps: [
      <>
        CLI を用意します。vulnora のリポジトリのフォルダで{" "}
        <code>docker build -f infra/Dockerfile --target dist --output type=local,dest=dist .</code> を実行し、
        <code>dist</code> にできた自分の OS のアーカイブを展開します（Docker だけで作れます）。
      </>,
      "「設定」→「API トークン」でトークンを発行します。",
      <>
        展開したフォルダで <code>vulnora set-token</code> を実行して保存するか、環境変数 <code>VULNORA_API_TOKEN</code> に入れます。
      </>,
      <>
        <code>vulnora projects</code> でプロジェクトの ID を確かめ、<code>vulnora scan -project ID -wait</code> などを実行します。
      </>,
    ],
    tips: [
      <>
        Windows の PowerShell では、<code>{".\\vulnora.exe projects"}</code> のように書きます。macOS と Linux では{" "}
        <code>./vulnora projects</code> です。
      </>,
      <>
        Docker で起動しているとき、PC のフォルダを使わないコマンド（<code>projects</code>、<code>scan</code>、<code>report</code> など）は、
        <code>docker compose -f infra/compose.yaml exec vulnora vulnora projects</code> のように、コンテナの中でも実行できます。
      </>,
      "トークンは、発行した利用者のロールで動きます（利用者の管理、パスワードの変更、トークンの発行はできません）。画面でいつでも失効させられます。",
      <>
        定期的に新しい脆弱性を拾うときは、OS のスケジューラーから <code>vulnora update-db</code> と{" "}
        <code>vulnora recheck -project ID -wait</code> を呼びます。Docker では{" "}
        <code>docker compose -f infra/compose.yaml run --rm vulnora update-db</code> と{" "}
        <code>docker compose -f infra/compose.yaml exec vulnora vulnora recheck -project ID -wait</code> です。
      </>,
    ],
    keywords: "CLI コマンド トークン scan recheck report upload スケジュール Docker Windows PowerShell 用意",
  },
  {
    id: "users",
    title: "利用者を追加する",
    summary: "複数人で使うときに、管理者が利用者とロールを決めます。",
    who: "管理者",
    steps: [
      "「設定」→「利用者」で、メールアドレスとロール（閲覧者・メンバー・管理者）を入れます。",
      "表示された仮のパスワードを、本人に渡します（メールは送りません）。",
      "本人は、最初のログインで新しいパスワードに変えます。",
    ],
    tips: [
      "閲覧者は結果を見ることとレポートの出力、メンバーはそれに加えて取り込み・スキャン・対応状況の記録など、管理者はさらに設定の変更とプロジェクトの削除ができます。",
      "停止すると、ログインと API トークンが使えなくなります。データは残ります。",
    ],
    keywords: "利用者 ロール 管理者 メンバー 閲覧者 招待 停止",
  },
  {
    id: "account",
    title: "アカウントを守る",
    summary: "多要素認証を有効にし、パスワードを忘れたときの戻し方を知っておきます。",
    steps: [
      "「設定」→「多要素認証」で、認証アプリで QR コードを読み取り、6桁のコードを入れます。",
      "表示された復旧コード（10 個）を、安全な場所に控えます。",
    ],
    tips: [
      <>
        パスワードを忘れたら、サーバーで <code>vulnora reset-password -user メールアドレス</code> を実行するか、管理者に再設定を頼みます。
      </>,
      "ログインに5回続けて失敗すると、しばらく待たされます。",
    ],
    keywords: "パスワード 多要素認証 TOTP 復旧コード ログイン 忘れた",
  },
];

const FAQ: { q: string; a: ReactNode }[] = [
  {
    q: "同じ検出が2重に出ます",
    a: "古い版のアップロードが残っています。プロジェクトの画面のアップロード一覧で古い版を削除するか、次からは「古い版を置き換える」を付けたまま上げ直します。",
  },
  {
    q: "スキャンが失敗しました",
    a: (
      <>
        スキャン履歴のツールごとの行に原因が出ます。Docker が動いているか、<code>update-db</code>{" "}
        を実行したかを確かめ、「失敗したツールを再実行」を押します。
      </>
    ),
  },
  {
    q: "コードは外部に送られますか",
    a: "既定では送りません。スキャン中は外部と通信しません。外部の AI への送信は既定で無効です。管理者が有効にし、プロジェクトごとに送ってよい範囲を決めたときだけ、1件ずつ内容を確かめてから送ります。",
  },
  {
    q: "検出が0件なら安全ですか",
    a: "安全とは限りません。0件は、4つのツールのルールに当たるものが、取り込んだファイルに見つからなかったという意味です。動かしての検査、サーバーの設定、コンテナイメージの OS パッケージ、依存ライブラリのライセンス、認可の抜けなど仕様に関わる不備は調べません（「調べる範囲と、調べないもの」）。スキャンの条件でパスやツールを絞っているときは、その外も調べていません。",
  },
  {
    q: "スキャンボタンが押せません",
    a: "先にコードを取り込む必要があります。閲覧者のロールでは、スキャンできません。",
  },
  {
    q: "新しく公開された脆弱性を見つけたい",
    a: (
      <>
        <code>update-db</code> で脆弱性 DB を更新し、プロジェクトの画面の「脆弱性 DB
        と照合し直す」を押します。コードを変えたときは、取り込み直してスキャンします。
      </>
    ),
  },
  {
    q: "「取得していないか、古いデータがあります」と出ます",
    a: (
      <>
        <code>update-db</code> で取得するデータ（脆弱性 DB、EPSS、KEV、スキャンツールのイメージ）が無いか、取得から 7
        日を超えています。どれが古いかは、設定の画面の「スキャンのデータ」で見られます。<code>update-db</code>{" "}
        を実行してください（サーバーで動かしているときは、サーバーの管理者がサーバーで実行します）。
      </>
    ),
  },
];

function textOf(node: ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (node && typeof node === "object" && "props" in node) return textOf((node.props as { children?: ReactNode }).children);
  return "";
}

// matchGuide は、検索の言葉（空白で区切ったものすべて）が、カードの文に含まれるかを返す。
export function matchGuide(g: Guide, query: string): boolean {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return true;
  const text = [g.title, g.summary, g.keywords ?? "", ...g.steps.map(textOf), ...(g.tips ?? []).map(textOf)].join(" ").toLowerCase();
  return words.every((w) => text.includes(w));
}

// FAQ_ID は、一覧の「よくある質問」の項目。
const FAQ_ID = "faq";

export function Help() {
  const { me } = useRole();
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string>(GUIDES[0]?.id ?? FAQ_ID);
  const [notice, setNotice] = useState<string | null>(null);
  const shown = useMemo(() => GUIDES.filter((g) => matchGuide(g, query)), [query]);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const moved = useRef(false);

  // 絞り込みで選んでいた作業が消えたら、残った最初の作業を出す。
  useEffect(() => {
    if (selected !== FAQ_ID && !shown.some((g) => g.id === selected)) setSelected(shown[0]?.id ?? FAQ_ID);
  }, [shown, selected]);

  // 利用者が選んだときだけ、本文の見出しへフォーカスを移す（キーボードと読み上げのため）。
  // biome-ignore lint/correctness/useExhaustiveDependencies: 選んだ項目が変わったときに動かす
  useEffect(() => {
    if (!moved.current) return;
    moved.current = false;
    const h = headingRef.current;
    if (!h) return;
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    h.scrollIntoView?.({ behavior: reduce ? "auto" : "smooth", block: "nearest" });
    h.focus({ preventScroll: true });
  }, [selected]);

  function open(id: string) {
    moved.current = true;
    setSelected(id);
  }

  function onResetTours() {
    if (!me) return;
    resetTours(me.id);
    writeFlag(me.id, FLAG_ONBOARDING_DISMISSED, false);
    setNotice("ツアーとチェックリストを戻しました。各画面を開くと、もう一度表示されます。");
  }

  const index = GUIDES.findIndex((g) => g.id === selected);
  const guide = GUIDES[index];
  const prev = index > 0 ? GUIDES[index - 1] : undefined;
  const next = index >= 0 && index < GUIDES.length - 1 ? GUIDES[index + 1] : undefined;

  return (
    <section className="help">
      <p className="breadcrumb">
        <a href="#/">プロジェクト</a> / 使い方
      </p>
      <header className="page-head">
        <div>
          <p className="eyebrow">Help</p>
          <h1>使い方</h1>
          <p className="lead">一覧からやりたいことを選ぶと、押す順番が出ます。各画面の「この画面のツアー」でも、部品を順に案内します。</p>
        </div>
      </header>

      <nav className="help-flow" aria-label="はじめての流れ">
        <ol>
          {FLOW.map((f, i) => (
            <li key={f.title}>
              <button type="button" className={selected === f.guide ? "is-active" : undefined} onClick={() => open(f.guide)}>
                <span className="help-flow-num" aria-hidden="true">
                  {i + 1}
                </span>
                <span className="help-flow-text">
                  <span className="help-flow-title">{f.title}</span>
                  <span className="help-flow-detail">{f.detail}</span>
                </span>
              </button>
            </li>
          ))}
        </ol>
      </nav>

      <div className="help-layout">
        <aside className="help-side">
          <label htmlFor="help-query" className="help-search-label">
            やりたいことで探す
          </label>
          <input
            id="help-query"
            type="search"
            value={query}
            maxLength={100}
            placeholder="例: レポート、パスワード"
            onChange={(e) => setQuery(e.target.value)}
          />
          <p className="muted small help-count" aria-live="polite">
            {shown.length} 件
          </p>
          <nav aria-label="作業の一覧">
            <ul className="help-nav">
              {shown.map((g) => (
                <li key={g.id}>
                  <button type="button" aria-current={selected === g.id ? "true" : undefined} onClick={() => open(g.id)}>
                    {g.title}
                  </button>
                </li>
              ))}
              {shown.length === 0 && <li className="muted small help-none">見つかりませんでした。</li>}
              <li className="help-nav-sep">
                <button type="button" aria-current={selected === FAQ_ID ? "true" : undefined} onClick={() => open(FAQ_ID)}>
                  よくある質問
                </button>
              </li>
            </ul>
          </nav>
          <div className="help-side-tools">
            <button type="button" onClick={onResetTours}>
              ツアーとチェックリストをもう一度見る
            </button>
            {notice && (
              <p className="muted small" role="status">
                {notice}
              </p>
            )}
          </div>
        </aside>

        <article className="help-main panel" aria-labelledby="help-title">
          {guide ? (
            <>
              <div className="help-main-head">
                <h2 id="help-title" ref={headingRef} tabIndex={-1}>
                  {guide.title}
                </h2>
                {guide.who && <span className="help-who">{guide.who}</span>}
              </div>
              <p className="help-summary">{guide.summary}</p>
              <ol className="help-steps">
                {guide.steps.map((st, i) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: 固定の手順で、並べ替えない
                  <li key={i}>
                    <span className="help-step-num" aria-hidden="true">
                      {i + 1}
                    </span>
                    <span className="help-step-text">{st}</span>
                  </li>
                ))}
              </ol>
              {guide.tips && (
                <section className="help-tips" aria-label="注意">
                  <h3>注意</h3>
                  <ul>
                    {guide.tips.map((t, i) => (
                      // biome-ignore lint/suspicious/noArrayIndexKey: 固定の注意書きで、並べ替えない
                      <li key={i}>{t}</li>
                    ))}
                  </ul>
                </section>
              )}
              <div className="help-pager">
                {prev ? (
                  <button type="button" className="ghost" onClick={() => open(prev.id)}>
                    ← {prev.title}
                  </button>
                ) : (
                  <span />
                )}
                {next && (
                  <button type="button" className="ghost" onClick={() => open(next.id)}>
                    {next.title} →
                  </button>
                )}
              </div>
            </>
          ) : (
            <>
              <h2 id="help-title" ref={headingRef} tabIndex={-1}>
                よくある質問
              </h2>
              <div className="help-faq">
                {FAQ.map((f) => (
                  <details key={f.q}>
                    <summary>{f.q}</summary>
                    <p>{f.a}</p>
                  </details>
                ))}
              </div>
            </>
          )}
        </article>
      </div>

      <p className="muted small help-more">
        上限、隔離の仕組み、記録に残るものなどの細かい仕様は、リポジトリの <code>docs/usage.md</code> にあります。
      </p>
    </section>
  );
}
