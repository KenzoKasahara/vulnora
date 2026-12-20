-- 状態と区分を表す列に CHECK 制約を足す（Issue #314）。
--
-- いままで取りうる値を守っていたのはアプリ側（store などの定数）だけだった。不具合や手作業の修正で範囲外の値が入っても、
-- DB が止めるようにする。値はスキーマのコメントではなく、コードの定数から取った（コメントとずれていたものがある）。
-- 値を足すときは、定数と一緒に、新しいマイグレーションで制約を張り直す。
--
-- PostgreSQL の DB は #142 以降に 0016 から作られていて、SQLite のころのデータは移していない。
-- 既存の行は、ここに挙げた値だけのはず。満たさない行があれば、このマイグレーションが失敗して起動が止まる。
--
-- 対象にしない列:
--   - tool、category: ツールを替えたり足したりすると増える
--   - AI の出力を入れる列（ai_analyses.fp_likelihood、priority_judgements.exposure など）: 検証は ai パッケージで行い、
--     失敗した解析では空のまま残る
--   - finding_events.field、old_value、new_value: 追記だけの履歴で、過去の表記を残す

-- 状態（store/scans.go、store/ai_cancel.go、store/ai_external.go）
ALTER TABLE scan_runs ADD CONSTRAINT scan_runs_status_check
    CHECK (status IN ('queued', 'running', 'succeeded', 'partial', 'failed'));
ALTER TABLE scan_runs ADD CONSTRAINT scan_runs_kind_check
    CHECK (kind IN ('scan', 'recheck'));
ALTER TABLE scan_tasks ADD CONSTRAINT scan_tasks_status_check
    CHECK (status IN ('queued', 'running', 'succeeded', 'failed'));
-- 解析と判定は、利用者が中止できる（canceled。Issue #140）
ALTER TABLE ai_analyses ADD CONSTRAINT ai_analyses_status_check
    CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'canceled'));
ALTER TABLE priority_judgements ADD CONSTRAINT priority_judgements_status_check
    CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'canceled'));
ALTER TABLE ai_transmissions ADD CONSTRAINT ai_transmissions_status_check
    CHECK (status IN ('previewed', 'confirmed', 'sent', 'failed'));
ALTER TABLE finding_tracks ADD CONSTRAINT finding_tracks_status_check
    CHECK (status IN ('open', 'in_progress', 'fixed', 'accepted', 'false_positive'));
ALTER TABLE finding_events ADD CONSTRAINT finding_events_actor_check
    CHECK (actor IN ('user', 'system'));

-- 重大度と優先度（scan/normalize.go。優先度は 0 が最優先で 3 まで）
ALTER TABLE findings ADD CONSTRAINT findings_severity_check
    CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown'));
ALTER TABLE findings ADD CONSTRAINT findings_priority_check
    CHECK (priority BETWEEN 0 AND 3);
ALTER TABLE finding_tracks ADD CONSTRAINT finding_tracks_priority_override_check
    CHECK (priority_override IS NULL OR priority_override BETWEEN 0 AND 3);
ALTER TABLE priority_judgements ADD CONSTRAINT priority_judgements_priority_check
    CHECK (priority IS NULL OR priority BETWEEN 0 AND 3);

-- 権限と外部送信の区分（store/users.go、store/ai_external.go）
ALTER TABLE users ADD CONSTRAINT users_role_check
    CHECK (role IN ('admin', 'member', 'viewer'));
ALTER TABLE projects ADD CONSTRAINT projects_classification_check
    CHECK (classification IN ('C0', 'C1', 'C2', 'C3'));
ALTER TABLE projects ADD CONSTRAINT projects_send_level_check
    CHECK (send_level IN ('none', 'metadata', 'snippet', 'full'));
ALTER TABLE ai_transmissions ADD CONSTRAINT ai_transmissions_classification_check
    CHECK (classification IN ('C0', 'C1', 'C2', 'C3'));
ALTER TABLE ai_transmissions ADD CONSTRAINT ai_transmissions_send_level_check
    CHECK (send_level IN ('none', 'metadata', 'snippet', 'full'));

-- 種類（upload/validate.go、document/document.go、store/diagrams.go、diagram/image.go）
-- git は Git の URL からの取り込み（#194 で削除）。前に取り込んだ版の記録に残る
ALTER TABLE uploads ADD CONSTRAINT uploads_kind_check
    CHECK (kind IN ('zip', 'tar.gz', 'file', 'git'));
ALTER TABLE documents ADD CONSTRAINT documents_format_check
    CHECK (format IN ('md', 'txt'));
ALTER TABLE diagrams ADD CONSTRAINT diagrams_origin_check
    CHECK (origin IN ('repo', 'upload', 'iac', 'source', 'image'));

-- 真偽を 0 / 1 の整数で持つ列（internal/store/db.go の前提）
ALTER TABLE scan_runs ADD CONSTRAINT scan_runs_has_sbom_check CHECK (has_sbom IN (0, 1));
ALTER TABLE findings ADD CONSTRAINT findings_kev_check CHECK (kev IN (0, 1));
ALTER TABLE diagrams ADD CONSTRAINT diagrams_inferred_check CHECK (inferred IN (0, 1));
ALTER TABLE diagrams ADD CONSTRAINT diagrams_has_image_check CHECK (has_image IN (0, 1));
ALTER TABLE priority_judgements ADD CONSTRAINT priority_judgements_diagram_inferred_check CHECK (diagram_inferred IN (0, 1));
ALTER TABLE documents ADD CONSTRAINT documents_masked_check CHECK (masked IN (0, 1));
ALTER TABLE documents ADD CONSTRAINT documents_use_for_ai_check CHECK (use_for_ai IN (0, 1));
ALTER TABLE users ADD CONSTRAINT users_disabled_check CHECK (disabled IN (0, 1));
ALTER TABLE users ADD CONSTRAINT users_must_change_password_check CHECK (must_change_password IN (0, 1));
ALTER TABLE users ADD CONSTRAINT users_totp_enabled_check CHECK (totp_enabled IN (0, 1));
