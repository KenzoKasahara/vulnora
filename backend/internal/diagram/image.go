package diagram

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"strings"
	"unicode/utf8"
)

// 構成図の画像（Issue #70）。
//
// 画像は顧客から預かった資料で、信頼できない入力として扱う。
// 先頭のバイトで形式（PNG、JPEG）を確かめ、デコードする前に縦横の大きさを確かめる（展開すると巨大になる画像を断る）。
// 読み直して PNG で書き出すので、撮影日時や位置などの付加情報（メタデータ）は残らない。
// 大きすぎる画像は縮める。モデルに渡す量を抑えるためで、構成図の文字が読める程度の大きさは残す。
const (
	// MaxImageUploadBytes はアップロードで受け付ける画像のファイルの上限。
	MaxImageUploadBytes = 10 << 20
	// maxImageSide は受け付ける画像の縦と横の上限（画素）。
	maxImageSide = 10000
	// maxImagePixels は受け付ける画像の画素数の上限。
	maxImagePixels = 40_000_000
	// MaxImageSide は保存とモデルへの受け渡しに使う画像の長い辺の上限（画素）。これより大きければ縮める。
	MaxImageSide = 2048
)

// OriginImage は画像から作った図の入手元。store.DiagramOriginImage と同じ値。
const OriginImage = "image"

// ImageNote は、画像から AI で読み取って作った図に添える注意書き。
const ImageNote = "この構成図は、画像の構成図をローカルの AI で読み取って作った下書きです。矢印の向きやつながりを読み違えることがあるので、元の画像と見比べて確かめてください。"

// PrepareImage は構成図の画像を検証し、必要なら縮めて、PNG で書き出し直したものを返す。
// 受け付けるのは PNG と JPEG だけ。拡張子ではなく中身で確かめる。
func PrepareImage(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, invalid("画像が空です")
	}
	if len(data) > MaxImageUploadBytes {
		return nil, invalid("画像のファイルサイズが上限（10MB）を超えています")
	}
	var decode func([]byte) (image.Image, error)
	var config func([]byte) (image.Config, error)
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		decode = func(b []byte) (image.Image, error) { return png.Decode(bytes.NewReader(b)) }
		config = func(b []byte) (image.Config, error) { return png.DecodeConfig(bytes.NewReader(b)) }
	case bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}):
		decode = func(b []byte) (image.Image, error) { return jpeg.Decode(bytes.NewReader(b)) }
		config = func(b []byte) (image.Config, error) { return jpeg.DecodeConfig(bytes.NewReader(b)) }
	default:
		return nil, invalid("構成図の画像は PNG か JPEG にしてください")
	}
	cfg, err := config(data)
	if err != nil {
		return nil, invalid("画像を読めません（壊れているか、対応していない形式です）")
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxImageSide || cfg.Height > maxImageSide || cfg.Width*cfg.Height > maxImagePixels {
		return nil, invalid(fmt.Sprintf("画像が大きすぎます（縦横 %d 画素、合計 %d 万画素まで）", maxImageSide, maxImagePixels/10000))
	}
	img, err := decode(data)
	if err != nil {
		return nil, invalid("画像を読めません（壊れているか、対応していない形式です）")
	}
	img = shrink(img, MaxImageSide)
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// shrink は、長い辺が maxSide を超える画像を、縦横の比を保って縮める（面積平均）。超えなければそのまま返す。
// 依存を増やさないため、標準ライブラリだけで縮める。
func shrink(src image.Image, maxSide int) image.Image {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= maxSide && h <= maxSide {
		return src
	}
	nw, nh := maxSide, h*maxSide/w
	if h > w {
		nw, nh = w*maxSide/h, maxSide
	}
	nw, nh = max(nw, 1), max(nh, 1)
	dst := image.NewNRGBA(image.Rect(0, 0, nw, nh))
	for y := range nh {
		y0, y1 := b.Min.Y+y*h/nh, b.Min.Y+(y+1)*h/nh
		for x := range nw {
			x0, x1 := b.Min.X+x*w/nw, b.Min.X+(x+1)*w/nw
			var r, g, bl, a, n uint64
			for sy := y0; sy < max(y1, y0+1); sy++ {
				for sx := x0; sx < max(x1, x0+1); sx++ {
					cr, cg, cb, ca := src.At(sx, sy).RGBA()
					r, g, bl, a, n = r+uint64(cr), g+uint64(cg), bl+uint64(cb), a+uint64(ca), n+1
				}
			}
			// RGBA() は 16 ビットのアルファ乗算済みの値。NRGBA の 8 ビットに戻す。
			c := color.RGBA64{R: uint16(r / n), G: uint16(g / n), B: uint16(bl / n), A: uint16(a / n)} //nolint:gosec // G115: 16 ビットの値の平均なので 16 ビットに収まる
			dst.Set(x, y, c)
		}
	}
	return dst
}

// Reading は、画像の構成図から AI が読み取った部品、囲み（ゾーン）、矢印。
type Reading struct {
	Nodes []ReadingNode `json:"nodes"`
	Edges []ReadingEdge `json:"edges"`
}

// ReadingNode は読み取った部品。
type ReadingNode struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Path  string `json:"path"`
	Zone  string `json:"zone"`
	Kind  string `json:"kind"`
}

// ReadingEdge は読み取った矢印。From と To は部品の ID。
type ReadingEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// 読み取った部品の種類。
const (
	ReadingActor     = "actor"
	ReadingService   = "service"
	ReadingDatastore = "datastore"
)

// maxReadingIDRunes は、読み取った部品の ID の長さの上限。
const maxReadingIDRunes = 60

// ErrNothingRead は、画像から部品を1つも読み取れなかったことを表す。
var ErrNothingRead = invalid("画像から構成図の部品を読み取れませんでした。構成図の画像か、文字が読める大きさかを確認してください")

// FromReading は、AI が読み取った結果から Mermaid の flowchart を組み立てる。
// AI の出力は信頼できないので、ラベルは記号を除いてから入れ、ID はアプリが振り直す（AI の ID は図に出さない）。
// 存在しない部品を指す矢印、自分自身への矢印、重複は捨てる。部品と矢印の数には上限を設ける。
func FromReading(r Reading) (string, error) {
	type zoned struct {
		name  string
		nodes []int
	}
	var b strings.Builder
	b.WriteString("%% " + clean(ImageNote, 200) + "\n")
	b.WriteString("flowchart LR\n")

	index := map[string]int{}
	var labels []string
	var kinds []string
	var zones []zoned
	zoneOf := map[string]int{}
	var outside []int
	dropped := 0
	for _, n := range r.Nodes {
		id := strings.TrimSpace(n.ID)
		label := clean(n.Label, maxLabelRune)
		if id == "" || utf8.RuneCountInString(id) > maxReadingIDRunes || label == "" {
			continue
		}
		if _, dup := index[id]; dup {
			continue
		}
		if len(labels) >= maxNodes {
			dropped++
			continue
		}
		if p := clean(n.Path, maxLabelRune); p != "" && !strings.Contains(label, p) {
			label += "<br/>" + p
		}
		i := len(labels)
		index[id] = i
		labels = append(labels, label)
		kinds = append(kinds, n.Kind)
		if z := clean(n.Zone, maxLabelRune); z != "" {
			zi, ok := zoneOf[z]
			if !ok {
				zi = len(zones)
				zoneOf[z] = zi
				zones = append(zones, zoned{name: z})
			}
			zones[zi].nodes = append(zones[zi].nodes, i)
		} else {
			outside = append(outside, i)
		}
	}
	if len(labels) == 0 {
		return "", ErrNothingRead
	}

	writeNode := func(indent string, i int) {
		open, closing := "[", "]"
		switch kinds[i] {
		case ReadingActor:
			open, closing = "([", "])"
		case ReadingDatastore:
			open, closing = "[(", ")]"
		}
		fmt.Fprintf(&b, "%sn%d%s\"%s\"%s\n", indent, i, open, labels[i], closing)
	}
	for _, i := range outside {
		writeNode("    ", i)
	}
	for zi, z := range zones {
		fmt.Fprintf(&b, "    subgraph z%d[\"%s\"]\n", zi, z.name)
		for _, i := range z.nodes {
			writeNode("        ", i)
		}
		b.WriteString("    end\n")
	}
	if dropped > 0 {
		fmt.Fprintf(&b, "    more[\"ほか %d 件は省略\"]\n", dropped)
	}
	seen := map[[2]int]bool{}
	edges := 0
	for _, e := range r.Edges {
		from, ok1 := index[strings.TrimSpace(e.From)]
		to, ok2 := index[strings.TrimSpace(e.To)]
		if !ok1 || !ok2 || from == to || seen[[2]int{from, to}] || edges >= maxEdges {
			continue
		}
		seen[[2]int{from, to}] = true
		edges++
		fmt.Fprintf(&b, "    n%d --> n%d\n", from, to)
	}
	text := strings.TrimRight(b.String(), "\n")
	// 保存する構成図と同じ検証を通す（大きさ、制御文字、``` など）。
	return Normalize(text)
}
