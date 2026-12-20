package server

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/KenzoKasahara/vulnora/backend/internal/diagram"
)

// candidateCache は、構成図の候補を探した結果を、直近の1プロジェクト分だけ持つ（Issue #371）。
//
// 候補を探すには、スキャン対象を最大20万件たどり、最大300ファイルを読む。一覧を見てから選んで保存する画面の流れで、
// 同じ探索を繰り返さないために使う。鍵はスキャン対象の版（workspace の SourceVersion。スキャンの sourceKey と同じ）。
// アップロードは展開したあと書き換えないので、鍵が同じなら中身も同じ。
// 探索は、candidatesMu でプロセス全体で同時に1つにする（Issue #406）。キャッシュの mu は、探索のあいだは持たない。
// 持つ図は、diagram.FindCandidates が伏せたあとのもので、シークレットの生値は持たない（Issue #412。要件定義書 8章の条件）。
// それでも顧客のコードの内容なので、プロジェクトやアップロードを削除したら forget で消す。
// 探しているあいだに forget されたら、その結果は持たない（gen で見分ける）。
// 写しは slices.Clone の浅い写しで足りる（diagram.Candidate は文字列と整数だけを持つため）。Candidate にスライスやマップ、
// ポインタを足すときは深い写しにすること（呼び出し側が書き換えた値が、持っている結果に書き戻されないように）。
type candidateCache struct {
	mu        sync.Mutex
	gen       uint64
	ok        bool
	projectID int64
	key       string
	items     []diagram.Candidate
}

// get は、プロジェクトと版が一致する結果の写しを返す。無ければ、put に渡す世代を返す。
func (c *candidateCache) get(projectID int64, key string) ([]diagram.Candidate, uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ok || c.projectID != projectID || c.key != key {
		return nil, c.gen, false
	}
	return slices.Clone(c.items), c.gen, true
}

// put は、get のあとに forget が無かったときだけ結果を持つ。
func (c *candidateCache) put(gen uint64, projectID int64, key string, items []diagram.Candidate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen {
		return
	}
	c.ok, c.projectID, c.key, c.items = true, projectID, key, slices.Clone(items)
}

// forget は、プロジェクトの結果を持っていれば消す。
func (c *candidateCache) forget(projectID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	if c.ok && c.projectID == projectID {
		c.ok, c.projectID, c.key, c.items = false, 0, "", nil
	}
}

// errCandidatesBusy は、ほかの候補の探索が実行中であることを表す（Issue #406）。
var errCandidatesBusy = errors.New("ほかの構成図の候補を探しています。終わってからもう一度試してください")

// findCandidates は、プロジェクト id の構成図の候補を返す。返すスライスは写しで、呼び出し側が書き換えてよい。
// 持っている結果を返すときは、ロックを取らない。探すときは、プロセス全体で同時に1つにし、実行中なら
// errCandidatesBusy を返す（Issue #406。自動生成の generateMu とは別のロック）。ctx が終わったら打ち切り、結果は持たない。
func (s *Server) findCandidates(ctx context.Context, id int64) ([]diagram.Candidate, error) {
	key, err := s.WS.SourceVersion(id)
	if err != nil {
		return nil, err
	}
	items, gen, ok := s.candidates.get(id, key)
	if ok {
		return items, nil
	}
	if !s.candidatesMu.TryLock() {
		return nil, errCandidatesBusy
	}
	defer s.candidatesMu.Unlock()
	items, err = diagram.FindCandidates(ctx, s.WS.SourceDir(id))
	if err != nil {
		return nil, err
	}
	s.candidates.put(gen, id, key, items)
	return items, nil
}
