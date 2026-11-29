package store

import (
	"context"
	"errors"
	"testing"
)

// Issue #37: 構成図はプロジェクトごとに1つで、保存し直すと置き換わり、プロジェクトを削除すると一緒に消える。
func TestDiagram(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p1, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p1"})
	p2, _ := s.CreateProject(ctx, DefaultOrganizationID, ProjectInput{Name: "p2"})

	if _, err := s.GetDiagram(ctx, p1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("無いときの err = %v", err)
	}
	if err := s.DeleteDiagram(ctx, p1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("無いときの削除の err = %v", err)
	}
	if _, err := s.SaveDiagram(ctx, Diagram{ProjectID: 999, Origin: DiagramOriginIaC, Mermaid: "flowchart LR"}); err == nil {
		t.Fatal("無いプロジェクトに保存できた")
	}

	first, err := s.SaveDiagram(ctx, Diagram{ProjectID: p1.ID, Origin: DiagramOriginSource, Mermaid: "flowchart LR\n a-->b", Inferred: true})
	if err != nil {
		t.Fatal(err)
	}
	if !first.Inferred || first.Origin != DiagramOriginSource || first.SourcePath != "" || first.CreatedAt.IsZero() {
		t.Fatalf("first = %+v", first)
	}
	if _, err := s.SaveDiagram(ctx, Diagram{ProjectID: p2.ID, Origin: DiagramOriginUpload, Mermaid: "graph TD"}); err != nil {
		t.Fatal(err)
	}

	// 保存し直すと置き換わる（1プロジェクトに1つ）。
	second, err := s.SaveDiagram(ctx, Diagram{ProjectID: p1.ID, Origin: DiagramOriginRepo, Mermaid: "graph TD\n x-->y", SourcePath: "u1/docs/architecture.md"})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID || second.Inferred || second.Origin != DiagramOriginRepo || second.SourcePath != "u1/docs/architecture.md" {
		t.Fatalf("second = %+v", second)
	}
	got, err := s.GetDiagram(ctx, p1.ID)
	if err != nil || got.Mermaid != "graph TD\n x-->y" {
		t.Fatalf("got = %+v, err = %v", got, err)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM diagrams`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("diagrams = %d, err = %v", n, err)
	}

	// プロジェクトを削除すると、そのプロジェクトの構成図だけが消える。
	if err := s.DeleteProject(ctx, p1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDiagram(ctx, p1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("プロジェクト削除後の err = %v", err)
	}
	if _, err := s.GetDiagram(ctx, p2.ID); err != nil {
		t.Fatalf("別のプロジェクトの構成図が消えた: %v", err)
	}
	if err := s.DeleteDiagram(ctx, p2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDiagram(ctx, p2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("削除後の err = %v", err)
	}
}
