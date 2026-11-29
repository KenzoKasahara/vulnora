-- スキャンの対象を絞る条件（Issue #248。2026-11-27 に利用者と合意）。
-- projects.scan_scope はプロジェクトの条件、scan_runs.scope はそのスキャンで使った条件の写し。
-- どちらも internal/scanscope の JSON で、空の文字列は条件を置いていない状態（全部のファイルを全部のツールでスキャンする）。
-- いままでのプロジェクトとスキャンは空になり、動きは変わらない。
ALTER TABLE projects ADD COLUMN scan_scope TEXT NOT NULL DEFAULT '';
ALTER TABLE scan_runs ADD COLUMN scope TEXT NOT NULL DEFAULT '';
