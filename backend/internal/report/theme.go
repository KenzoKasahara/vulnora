package report

// theme は Marp の default テーマに重ねる CSS。front-matter の style に入れる。
// 外部のフォントや画像は読み込まない（顧客の情報を扱うレポートを開いたときに外部へ通信しないため）。
// クラス: lead（表紙）、kpi（サマリー）、split（2列）、list（一覧の表）、appendix（付録）。
const theme = `
section {
  --ink: #1b2330;
  --muted: #5d6675;
  --line: #d9dee7;
  --soft: #f3f5f9;
  --accent: #2459d6;
  --accent-soft: #e8eefc;
  --warn: #b4232c;
  font-family: "Noto Sans JP", "Hiragino Kaku Gothic ProN", "Hiragino Sans", "Yu Gothic UI", "Meiryo", sans-serif;
  color: var(--ink);
  background: #ffffff;
  font-size: 24px;
  padding: 64px 72px 56px;
}
/* default テーマは place-content で上下中央に寄せる。表紙以外は上から詰める。 */
section:not(.lead) {
  place-content: start stretch !important;
}
section::after {
  color: var(--muted);
  font-size: 16px;
}
header, footer {
  color: var(--muted);
  font-size: 15px;
  letter-spacing: 0.04em;
}
h1 {
  color: var(--ink);
  font-size: 36px;
  margin: 0 0 24px;
  padding-left: 16px;
  border-left: 8px solid var(--accent);
  line-height: 1.3;
}
h2 {
  color: var(--accent);
  font-size: 28px;
}
strong {
  color: var(--accent);
}
ul {
  margin: 16px 0 0;
  padding-left: 1.2em;
}
li {
  margin: 6px 0;
  line-height: 1.5;
}
table {
  border-collapse: collapse;
  font-size: 18px;
  width: 100%;
  display: table;
}
th {
  background: var(--accent-soft);
  color: var(--ink);
  font-weight: 700;
  border: none;
  border-bottom: 2px solid var(--accent);
  padding: 8px 12px;
  white-space: nowrap;
}
td {
  border: none;
  border-bottom: 1px solid var(--line);
  padding: 7px 12px;
  vertical-align: top;
}
tr:nth-child(even) td {
  background: var(--soft);
}
section.lead {
  justify-content: center;
  padding: 80px 96px;
  background: linear-gradient(135deg, #13254d 0%, #2459d6 100%);
  color: #ffffff;
}
section.lead h1 {
  color: #ffffff;
  border-left-color: #8fb0ff;
  font-size: 54px;
  margin-bottom: 12px;
}
section.lead h2 {
  color: #dbe6ff;
  font-size: 34px;
  margin: 0 0 36px;
  padding-left: 24px;
}
section.lead p {
  color: #dbe6ff;
  font-size: 22px;
  padding-left: 24px;
  margin: 6px 0;
}
section.kpi table {
  font-size: 22px;
  table-layout: fixed;
}
section.kpi th {
  background: transparent;
  border-bottom: 2px solid var(--line);
  font-size: 22px;
  padding: 10px 8px;
}
section.kpi th:nth-child(1), section.kpi td:nth-child(1) { color: #c22a2a; }
section.kpi th:nth-child(2), section.kpi td:nth-child(2) { color: #d0631b; }
section.kpi th:nth-child(3), section.kpi td:nth-child(3) { color: #a07c00; }
section.kpi th:nth-child(4), section.kpi td:nth-child(4) { color: #5f6670; }
section.kpi td {
  font-size: 64px;
  font-weight: 700;
  text-align: center;
  padding: 18px 8px 22px;
  background: var(--soft);
  border-bottom: none;
}
section.kpi ul {
  margin-top: 28px;
  font-size: 22px;
}
section.split {
  display: grid;
  grid-template-columns: 3fr 2fr;
  grid-template-rows: auto 1fr;
  column-gap: 40px;
  align-content: start;
}
section.split h1 {
  grid-column: 1 / -1;
}
section.split table {
  font-size: 20px;
  align-self: start;
}
section.split td:last-child {
  font-weight: 700;
}
section.list table {
  font-size: 16px;
}
td:first-child strong, td:first-child em {
  font-style: normal;
  font-weight: 700;
}
td:first-child strong { color: #c22a2a; }
td:first-child em { color: #d0631b; }
td:first-child strong::before, td:first-child em::before {
  content: "● ";
}
td strong {
  color: var(--warn);
}
section.list td:nth-child(3) em {
  font-style: normal;
  font-size: 13px;
  font-weight: 700;
  color: var(--accent);
  border: 1px solid var(--accent);
  border-radius: 4px;
  padding: 0 5px;
  margin-right: 4px;
}
section.list p {
  color: var(--muted);
  font-size: 16px;
  margin-top: 12px;
}
section.appendix table {
  font-size: 18px;
}
section.appendix ul {
  font-size: 17px;
  color: var(--muted);
}
`
