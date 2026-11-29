-- スキャンで使った条件の正規表現（Issue #248）。internal/scanscope がスキャンを受け付けるときに作って写す。
-- 差分の SQL が、ファイルを選んだときと同じ正規表現で、検出結果がそのスキャンの条件の中にあるかを判定する。
-- 空なら、その側の条件はない（include が空なら全部、exclude が空なら除かない）。いままでのスキャンは空になる。
ALTER TABLE scan_runs ADD COLUMN scope_include_re TEXT NOT NULL DEFAULT '';
ALTER TABLE scan_runs ADD COLUMN scope_exclude_re TEXT NOT NULL DEFAULT '';
