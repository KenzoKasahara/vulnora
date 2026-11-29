package diagram

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

func encodePNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{R: uint8(x), G: uint8(y), B: 200, A: 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// withTextChunk は PNG の IEND の前に、付加情報（tEXt）を差し込む。
func withTextChunk(t *testing.T, p []byte, text string) []byte {
	t.Helper()
	i := bytes.LastIndex(p, []byte("IEND")) - 4
	if i < 0 {
		t.Fatal("IEND が無い")
	}
	data := []byte(text)
	var chunk bytes.Buffer
	_ = binary.Write(&chunk, binary.BigEndian, uint32(len(data))) //nolint:gosec // G115: テストの短い文字列
	chunk.WriteString("tEXt")
	chunk.Write(data)
	_ = binary.Write(&chunk, binary.BigEndian, crc32.ChecksumIEEE(append([]byte("tEXt"), data...)))
	return append(append(append([]byte{}, p[:i]...), chunk.Bytes()...), p[i:]...)
}

// fakeHeader は、IHDR の縦横だけを大きく申告した PNG を作る（中身は無い）。
func fakeHeader(w, h uint32) []byte {
	var ihdr bytes.Buffer
	_ = binary.Write(&ihdr, binary.BigEndian, w)
	_ = binary.Write(&ihdr, binary.BigEndian, h)
	ihdr.Write([]byte{8, 6, 0, 0, 0})
	var b bytes.Buffer
	b.WriteString("\x89PNG\r\n\x1a\n")
	_ = binary.Write(&b, binary.BigEndian, uint32(13))
	b.WriteString("IHDR")
	b.Write(ihdr.Bytes())
	_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte("IHDR"), ihdr.Bytes()...)))
	return b.Bytes()
}

func TestPrepareImage(t *testing.T) {
	small := encodePNG(t, 300, 200)
	var jpg bytes.Buffer
	if err := jpeg.Encode(&jpg, image.NewRGBA(image.Rect(0, 0, 120, 80)), nil); err != nil {
		t.Fatal(err)
	}

	// PNG と JPEG を受け付け、PNG で書き出し直す。付加情報は残らない。
	withMeta := withTextChunk(t, small, "GPS\x0035.6812,139.7671")
	for name, in := range map[string][]byte{"PNG": small, "JPEG": jpg.Bytes(), "付加情報つきの PNG": withMeta} {
		out, err := PrepareImage(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.HasPrefix(out, []byte("\x89PNG")) || bytes.Contains(out, []byte("tEXt")) || bytes.Contains(out, []byte("139.7671")) {
			t.Fatalf("%s: PNG で書き出し直されていない、または付加情報が残っている", name)
		}
	}
	if _, err := png.DecodeConfig(bytes.NewReader(withMeta)); err != nil {
		t.Fatalf("テストの付加情報つき PNG が壊れている: %v", err)
	}

	// 長い辺が MaxImageSide を超える画像は、比を保って縮める。
	big := encodePNG(t, MaxImageSide*2+10, 100)
	out, err := PrepareImage(big)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(out))
	if err != nil || cfg.Width != MaxImageSide || cfg.Height != 100*MaxImageSide/(MaxImageSide*2+10) {
		t.Fatalf("縮めた大きさ = %dx%d, err = %v", cfg.Width, cfg.Height, err)
	}
	if out, _ := PrepareImage(small); out != nil {
		if cfg, _ := png.DecodeConfig(bytes.NewReader(out)); cfg.Width != 300 || cfg.Height != 200 {
			t.Fatalf("小さい画像を縮めた: %dx%d", cfg.Width, cfg.Height)
		}
	}

	// 受け付けないもの。どれも利用者向けのエラーにする。
	bad := map[string][]byte{
		"空":    nil,
		"SVG":  []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
		"GIF":  []byte("GIF89a\x01\x00\x01\x00"),
		"PDF":  []byte("%PDF-1.7"),
		"テキスト": []byte("flowchart LR\n a --> b"),
		"PNG の先頭だけ（壊れている）":  []byte("\x89PNG\r\n\x1a\n\x00\x00"),
		"縦横を大きく申告（展開すると巨大）": fakeHeader(50000, 50000),
		"画素数が多すぎる":          fakeHeader(9000, 9000),
		"大きすぎるファイル":         append(append([]byte{}, small...), make([]byte, MaxImageUploadBytes)...),
	}
	for name, in := range bad {
		if _, err := PrepareImage(in); err == nil || !IsInvalid(err) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestFromReading(t *testing.T) {
	r := Reading{
		Nodes: []ReadingNode{
			{ID: "u", Label: "一般利用者", Kind: ReadingActor},
			{ID: "alb", Label: "ALB (ロードバランサ)", Zone: "AWS (公開ゾーン)", Kind: ReadingService},
			{ID: "api", Label: "在庫 API", Path: "app/api", Zone: "AWS (公開ゾーン)", Kind: ReadingService},
			{ID: "db", Label: "PostgreSQL（在庫DB）", Zone: "AWS (公開ゾーン)", Kind: ReadingDatastore},
			{ID: "admin", Label: "管理画面", Path: "app/admin", Zone: "社内ネットワーク（VPN 経由のみ）", Kind: ReadingService},
			{ID: "x", Label: `悪意"]; click n0 "javascript:alert(1)" %%<script>`, Zone: "社内ネットワーク（VPN 経由のみ）", Kind: "unknown-kind"},
			{ID: "api", Label: "重複した ID", Kind: ReadingService},
			{ID: "", Label: "ID なし", Kind: ReadingService},
			{ID: "nolabel", Label: "###", Kind: ReadingService},
		},
		Edges: []ReadingEdge{
			{From: "u", To: "alb"}, {From: "alb", To: "api"}, {From: "api", To: "db"}, {From: "admin", To: "api"},
			{From: "api", To: "db"},      // 重複
			{From: "api", To: "api"},     // 自分自身
			{From: "api", To: "missing"}, // 無い部品
			{From: "nolabel", To: "api"}, // 捨てた部品
		},
	}
	got, err := FromReading(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"flowchart LR",
		`n0(["一般利用者"])`,
		`subgraph z0["AWS (公開ゾーン)"]`,
		`n2["在庫 API<br/>app/api"]`,
		`n3[("PostgreSQL（在庫DB）")]`,
		`subgraph z1["社内ネットワーク（VPN 経由のみ）"]`,
		"n0 --> n1", "n1 --> n2", "n2 --> n3", "n4 --> n2",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q が無い:\n%s", want, got)
		}
	}
	if strings.Count(got, "-->") != 4 {
		t.Errorf("矢印の数:\n%s", got)
	}
	// ラベルの記号は除くので、引用符を閉じて Mermaid の命令（click など）を差し込むことはできない。語は文字として残ってよい。
	for _, bad := range []string{"<script>", "重複した ID", "ID なし", "###", "\"]; ", "\"javascript"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q が図に残っている:\n%s", bad, got)
		}
	}
	for _, line := range strings.Split(got, "\n")[1:] {
		if l := strings.TrimSpace(line); strings.HasPrefix(l, "click") || strings.HasPrefix(l, "%%") {
			t.Errorf("命令やコメントが差し込まれた: %q", line)
		}
	}
	// 判定（Issue #38）の選択肢として、部品のラベルを読める。囲みの名前は部品に含めない。
	comps := Components(got)
	if len(comps) != 6 || comps[0] != "一般利用者" || comps[2] != "在庫 API app/api" {
		t.Fatalf("Components = %q", comps)
	}
	for _, c := range comps {
		if strings.Contains(c, "公開ゾーン") {
			t.Fatalf("囲みの名前が部品になった: %q", comps)
		}
	}

	// 部品を1つも読めなければエラー。
	if _, err := FromReading(Reading{}); !errors.Is(err, ErrNothingRead) {
		t.Fatalf("空の err = %v", err)
	}
	// 部品の数の上限。
	var many Reading
	for i := range maxNodes + 5 {
		many.Nodes = append(many.Nodes, ReadingNode{ID: "id" + strings.Repeat("x", i), Label: "部品", Kind: ReadingService})
	}
	got, err = FromReading(many)
	if err != nil || !strings.Contains(got, "ほか 5 件は省略") {
		t.Fatalf("上限: %v\n%s", err, got)
	}
}

func TestNoteFor(t *testing.T) {
	if NoteFor(OriginImage, true) != ImageNote || NoteFor(OriginSource, true) != InferredNote || NoteFor(OriginIaC, false) != "" {
		t.Fatal("注意書きの選び方")
	}
}
