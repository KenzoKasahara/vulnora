package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// Issue #60: 文書はプロジェクトごとに複数持て、同じ内容は断り、プロジェクトを削除すると一緒に消える。
func TestDocuments(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p1, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p1"})
	p2, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p2"})
	doc := func(projectID int64, name, body string) Document {
		return Document{ProjectID: projectID, Name: name, Format: "md", Body: body, SizeBytes: int64(len(body)), SHA256: "sha-" + body}
	}

	if _, err := s.CreateDocument(ctx, doc(999, "a.md", "x")); err == nil {
		t.Fatal("無いプロジェクトに保存できた")
	}
	if _, err := s.GetDocument(ctx, p1.ID, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("無いときの err = %v", err)
	}
	if err := s.DeleteDocument(ctx, p1.ID, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("無いときの削除の err = %v", err)
	}

	first, err := s.CreateDocument(ctx, doc(p1.ID, "spec.md", "# 仕様"))
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == 0 || first.Body != "" || first.CreatedAt.IsZero() {
		t.Fatalf("first = %+v", first)
	}
	masked := doc(p1.ID, "ops.txt", "運用手順")
	masked.Format, masked.Masked = "txt", true
	second, err := s.CreateDocument(ctx, masked)
	if err != nil {
		t.Fatal(err)
	}

	// 同じ内容は、名前が違っても同じプロジェクトでは断る。別のプロジェクトには登録できる。
	if _, err := s.CreateDocument(ctx, doc(p1.ID, "copy.md", "# 仕様")); !errors.Is(err, ErrDocumentExists) {
		t.Fatalf("重複の err = %v", err)
	}
	if _, err := s.CreateDocument(ctx, doc(p2.ID, "spec.md", "# 仕様")); err != nil {
		t.Fatalf("別のプロジェクト: %v", err)
	}

	// 一覧は新しい順で、本文を含めない。
	items, total, err := s.ListDocuments(ctx, p1.ID, 0, 10)
	if err != nil || total != 2 || len(items) != 2 {
		t.Fatalf("items = %+v, total = %d, err = %v", items, total, err)
	}
	if items[0].ID != second.ID || !items[0].Masked || items[0].Format != "txt" || items[1].ID != first.ID || items[0].Body != "" || items[1].Body != "" {
		t.Fatalf("items = %+v", items)
	}
	if items, total, err := s.ListDocuments(ctx, p1.ID, 1, 1); err != nil || total != 2 || len(items) != 1 || items[0].ID != first.ID {
		t.Fatalf("ページング: %+v %d %v", items, total, err)
	}

	// 取得は本文つき。別のプロジェクトの ID では取れない。
	got, err := s.GetDocument(ctx, p1.ID, first.ID)
	if err != nil || got.Body != "# 仕様" || got.Name != "spec.md" || got.SizeBytes != int64(len("# 仕様")) {
		t.Fatalf("got = %+v, err = %v", got, err)
	}
	if _, err := s.GetDocument(ctx, p2.ID, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("別のプロジェクトからの取得の err = %v", err)
	}
	if err := s.DeleteDocument(ctx, p2.ID, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("別のプロジェクトからの削除の err = %v", err)
	}

	// AI 解析に使うか（Issue #63）。既定は使わず、付けたものだけを本文つきで返す。別のプロジェクトからは変えられない。
	if forAI, err := s.DocumentsForAI(ctx, p1.ID); err != nil || len(forAI) != 0 {
		t.Fatalf("既定で AI に使う: %+v %v", forAI, err)
	}
	if err := s.SetDocumentUseForAI(ctx, p2.ID, first.ID, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("別のプロジェクトからの切り替えの err = %v", err)
	}
	if err := s.SetDocumentUseForAI(ctx, p1.ID, second.ID, true); err != nil {
		t.Fatal(err)
	}
	forAI, err := s.DocumentsForAI(ctx, p1.ID)
	if err != nil || len(forAI) != 1 || forAI[0].ID != second.ID || forAI[0].Body != "運用手順" || !forAI[0].UseForAI {
		t.Fatalf("AI に使う文書: %+v %v", forAI, err)
	}
	if got, _ := s.GetDocument(ctx, p1.ID, second.ID); !got.UseForAI {
		t.Fatal("取得で useForAI が返らない")
	}
	if forAI, _ := s.DocumentsForAI(ctx, p2.ID); len(forAI) != 0 {
		t.Fatal("別のプロジェクトの文書が混ざった")
	}

	// 削除すると、同じ内容をもう一度登録できる。
	if err := s.DeleteDocument(ctx, p1.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateDocument(ctx, doc(p1.ID, "spec.md", "# 仕様")); err != nil {
		t.Fatalf("削除後の再登録: %v", err)
	}

	// 数の上限。
	for i := 2; i < MaxDocuments; i++ {
		if _, err := s.CreateDocument(ctx, doc(p1.ID, "n.md", fmt.Sprintf("body-%d", i))); err != nil {
			t.Fatalf("%d 件目: %v", i+1, err)
		}
	}
	if _, err := s.CreateDocument(ctx, doc(p1.ID, "over.md", "over")); !errors.Is(err, ErrTooManyDocuments) {
		t.Fatalf("上限の err = %v", err)
	}

	// プロジェクトを削除すると、そのプロジェクトの文書だけが消える。
	if err := s.DeleteProject(ctx, p1.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM documents`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("documents = %d, err = %v", n, err)
	}
	if _, total, err := s.ListDocuments(ctx, p2.ID, 0, 10); err != nil || total != 1 {
		t.Fatalf("別のプロジェクトの文書が消えた: %d %v", total, err)
	}
}
