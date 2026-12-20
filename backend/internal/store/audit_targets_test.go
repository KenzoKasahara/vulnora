package store

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// 組織の決まらない監査ログが増えないことを確かめる（Issue #333）。
//
// 監査ログの組織は、操作した人の組織、無ければ対象の組織（auditTargetOrg）で決める。
// 組織を持つ対象の種類を足したのに auditTargetOrg に足し忘れると、操作した人のいない処理で書いた行が
// 黙って組織を持たなくなり、どの組織の管理者にも見える（①②は組織が1つなので害はないが、③では漏れる）。

// auditNoOrgTargets は、組織を持たない対象の種類。アプリ全体の設定とプロンプトで、どの組織のものでもない。
// 操作した人がいれば、その人の組織になる。ここに足すのは、本当に組織を持たないものだけにする。
var auditNoOrgTargets = map[string]bool{
	"settings": true,
	"prompt":   true,
}

// auditTargetArg は、監査ログを書く関数と、対象の種類を渡す引数の位置（0 から数える）。
// 監査ログを書く関数を足したら、ここにも足す。
var auditTargetArg = map[string]int{
	"AddAuditLog": 2, // store.(*Store).AddAuditLog(ctx, action, targetType, ...)
	"addAuditLog": 4, // store.addAuditLog(ctx, ex, now, action, targetType, ...)
	"audit":       2, // server.(*Server).audit(r, action, targetType, ...)
	"cancelAI":    3, // server.(*Server).cancelAI(w, r, action, target, ...)。中で audit に渡す
}

// auditTargetUse は、ソースの中で監査ログに渡している対象の種類と、その場所。
type auditTargetUse struct {
	target string
	pos    string
}

// collectAuditTargets は、backend の Go のソース（テストを除く）を読み、監査ログを書く関数に渡している対象の種類を集める。
// 種類を確かめられない書き方は problems に入れる。
//   - 対象の種類を文字列の定数で渡していない。変数で渡してよいのは、auditTargetArg の関数の中で、
//     その関数が受け取った引数をそのまま渡すときだけ（cancelAI から audit へ、など）
//   - 監査ログを書く関数を、呼ばずに値として使っている（変数に入れてから呼ぶと、ここで数えられないため）
//   - audit_logs への INSERT を、store/audit.go の外に書いている（組織の決め方を通らないため）
func collectAuditTargets(t *testing.T, root string) (uses []auditTargetUse, problems []string) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		auditFile := filepath.ToSlash(path) == "../../internal/store/audit.go"
		// called は、呼び出しになっている式。skip は、名前の確かめを Ident では行わないもの
		// （セレクタの右側は SelectorExpr の側で確かめる。フィールドと関数の宣言の名前は、使っているのではない）。
		// これ以外で監査ログを書く関数の名前が出てきたら、値として使われている。
		called := map[ast.Node]bool{}
		skip := map[*ast.Ident]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				called[n.Fun] = true
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
					called[sel.Sel] = true
				}
			case *ast.SelectorExpr:
				skip[n.Sel] = true
			case *ast.Field:
				for _, id := range n.Names {
					skip[id] = true
				}
			case *ast.FuncDecl:
				skip[n.Name] = true
			}
			return true
		})
		inspect := func(root ast.Node, params map[string]bool) {
			ast.Inspect(root, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.BasicLit:
					if n.Kind == token.STRING && !auditFile && strings.Contains(strings.ToUpper(n.Value), "INSERT INTO AUDIT_LOGS") {
						problems = append(problems, fset.Position(n.Pos()).String()+": audit_logs への INSERT は store/audit.go の addAuditLog だけで行う")
					}
				case *ast.SelectorExpr:
					if _, ok := auditTargetArg[n.Sel.Name]; ok && !called[n] {
						problems = append(problems, fset.Position(n.Pos()).String()+": "+n.Sel.Name+" を呼ばずに値として使っている")
					}
				case *ast.Ident:
					if _, ok := auditTargetArg[n.Name]; ok && !called[n] && !skip[n] {
						problems = append(problems, fset.Position(n.Pos()).String()+": "+n.Name+" を呼ばずに値として使っている")
					}
				case *ast.CallExpr:
					var name string
					switch fun := n.Fun.(type) {
					case *ast.SelectorExpr:
						name = fun.Sel.Name
					case *ast.Ident:
						name = fun.Name
					}
					idx, ok := auditTargetArg[name]
					if !ok {
						return true
					}
					pos := fset.Position(n.Pos()).String()
					if len(n.Args) <= idx {
						problems = append(problems, pos+": 引数が足りない（auditTargetArg の位置が古い？）")
						return true
					}
					switch arg := n.Args[idx].(type) {
					case *ast.BasicLit:
						v, err := strconv.Unquote(arg.Value)
						if arg.Kind != token.STRING || err != nil {
							problems = append(problems, pos+": 対象の種類が文字列でない（"+name+"）")
							return true
						}
						uses = append(uses, auditTargetUse{target: v, pos: pos})
						return true
					case *ast.Ident:
						if params[arg.Name] {
							return true // ラッパーが受け取った種類を、そのまま渡している
						}
					}
					problems = append(problems, pos+": 対象の種類を文字列の定数で渡していない（"+name+"）")
				}
				return true
			})
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				inspect(decl, nil) // パッケージの変数に入れた関数リテラルの中も見る
				continue
			}
			if fn.Body == nil {
				continue
			}
			var params map[string]bool
			if _, ok := auditTargetArg[fn.Name.Name]; ok {
				params = map[string]bool{}
				for _, field := range fn.Type.Params.List {
					for _, id := range field.Names {
						params[id.Name] = true
					}
				}
			}
			inspect(fn.Body, params)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return uses, problems
}

// TestAuditTargetsHaveOrganization は、監査ログに渡している対象の種類が、すべて auditTargetOrg にあるか、
// 組織を持たないものとして auditNoOrgTargets に挙げてあることを確かめる。
func TestAuditTargetsHaveOrganization(t *testing.T) {
	uses, problems := collectAuditTargets(t, filepath.Join("..", ".."))
	for _, p := range problems {
		t.Error(p)
	}
	// 読み取りが働いていること（いまは 60 か所ほど。数が大きく減ったら、関数の名前か引数の位置が変わった）。
	if len(uses) < 40 {
		t.Fatalf("監査ログを書く箇所が %d か所しか見つからない。auditTargetArg が古い", len(uses))
	}
	seen := map[string]bool{}
	for _, u := range uses {
		seen[u.target] = true
		if _, ok := auditTargetOrg[u.target]; !ok && !auditNoOrgTargets[u.target] {
			t.Errorf("%s: 対象の種類 %q の組織の決め方が無い。組織を持つなら store.auditTargetOrg に、持たないなら auditNoOrgTargets に足す", u.pos, u.target)
		}
	}
	for target := range auditNoOrgTargets {
		if _, ok := auditTargetOrg[target]; ok {
			t.Errorf("%q が auditTargetOrg と auditNoOrgTargets の両方にある", target)
		}
	}
	// 使われていない種類が auditTargetOrg に残っていたら、名前の書き間違いを疑う。
	var unused []string
	for target := range auditTargetOrg {
		if !seen[target] {
			unused = append(unused, target)
		}
	}
	sort.Strings(unused)
	if len(unused) > 0 {
		t.Errorf("auditTargetOrg にあるが、どこからも使われていない種類: %v", unused)
	}
}

// TestAuditTargetOrgQueries は、auditTargetOrg のどの種類でも、操作した人がいないときに対象の組織が入ることを確かめる。
// SQL の書き間違いで、組織が黙って NULL になるのを防ぐ。種類を足したら、ここにも対象を作って足す。
func TestAuditTargetOrgQueries(t *testing.T) {
	ctx := context.Background()
	s, err := openFor(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// 既定の組織ではない組織に作る（既定の組織の 1 と取り違えても通らないように）。
	org, err := s.CreateOrganization(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser(ctx, org.ID, "u@example.com", "!", RoleAdmin, false)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.CreateAPIToken(ctx, u.ID, "t", "hash", nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.CreateProject(ctx, org.ID, ProjectInput{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	run, err := s.CreateScanRun(ctx, p.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertFindings(ctx, []Finding{
		{ScanRunID: run, ProjectID: p.ID, Tool: "semgrep", Category: "sast", RuleID: "r", Title: "t", Severity: "high", Priority: 1, Fingerprint: "fp"},
	}); err != nil {
		t.Fatal(err)
	}
	var findingID, trackID int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM findings WHERE scan_run_id = ?`, run).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM finding_tracks WHERE project_id = ?`, p.ID).Scan(&trackID); err != nil {
		t.Fatal(err)
	}
	doc, err := s.CreateDocument(ctx, Document{ProjectID: p.ID, Name: "spec.md", Format: "md", Body: "b"})
	if err != nil {
		t.Fatal(err)
	}
	up, err := s.CreateUpload(ctx, Upload{ProjectID: p.ID, OriginalName: "a.py", StoredName: "x.py", Kind: "file", SHA256: "h"})
	if err != nil {
		t.Fatal(err)
	}

	ids := map[string]int64{
		"user":          u.ID,
		"api_token":     tok.ID,
		"project":       p.ID,
		"scan_run":      run,
		"finding":       findingID,
		"finding_track": trackID,
		"document":      doc.ID,
		"upload":        up.ID,
	}
	for target := range auditTargetOrg {
		t.Run(target, func(t *testing.T) {
			id, ok := ids[target]
			if !ok {
				t.Fatalf("%q の対象を、このテストで作っていない", target)
			}
			action := "t." + target
			if err := s.AddAuditLog(ctx, action, target, id, ""); err != nil {
				t.Fatal(err)
			}
			if got := auditOrgOf(t, s, action); !got.Valid || got.Int64 != org.ID {
				t.Fatalf("organization_id = %+v, want %d", got, org.ID)
			}
		})
	}
}
