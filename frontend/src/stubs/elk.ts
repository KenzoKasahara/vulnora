// elkjs の代わり（Issue #93）。
//
// Mermaid は、図が ELK のレイアウト（layout: elk）を指定したときだけ elkjs を読み込む。vulnora は ELK を使わないうえ、
// elkjs のライセンス（EPL-2.0 または GPL-3.0 以上）は、vulnora（Apache-2.0）の成果物に入れると表示の義務が増える。
// そのため、ビルドの設定（vite.config.ts）で elkjs をこの部品に差し替え、成果物に入れない。
// 画面の初期化（Diagram.tsx）で layout を上書きできないようにしてあるので、ふつうはここまで来ない。来たときは描画の失敗にする。
export default class ELK {
  layout(): Promise<never> {
    return Promise.reject(new Error("ELK のレイアウトは使えません"));
  }
}
