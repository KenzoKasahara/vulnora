-- プロジェクトの契約終了日を「目標日」に変える（Issue #109。2026-11-13 に利用者と合意）。
-- 修正を終えたい日（リリース前の締め切りなど）として使う。過ぎても削除は促さない。値はそのまま引き継ぐ。
ALTER TABLE projects RENAME COLUMN contract_ends_on TO target_date;
