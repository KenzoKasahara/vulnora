-- 外部キーの不足を補う（Issue #313）。
--
-- projects.organization_id に外部キーを張る（users.organization_id には 0016 から張ってある）。
-- 組織を消す処理は無いので、users と同じく、参照されている組織は消せない（既定の NO ACTION）。
-- PostgreSQL の DB はすべて 0016 から作られ、プロジェクトは既定の組織（id = 1）か、CreateOrganization で作った組織を指す。
-- 無い組織を指す行があれば、このマイグレーションが失敗して起動が止まる。
ALTER TABLE projects ADD CONSTRAINT projects_organization_id_fkey
    FOREIGN KEY (organization_id) REFERENCES organizations(id);

-- 次の列には、意図して外部キーを張らない（2026-12-01 に利用者と合意。Issue #313）。
--
--   scan_runs.base_run_id（再照合の元のスキャン）:
--     スキャンは保存の上限（store.ScanRetention）を超えると古いものから消え、元のスキャンが再照合のスキャンより先に消える。
--     外部キーにして消えたときに NULL にすると、再照合のレポートの「スキャン #N の依存ライブラリの一覧（SBOM）を、
--     新しい脆弱性 DB と照合し直した結果です」（internal/report）が出なくなる。
--     番号は、どこから来た結果かの記録として残す。元のスキャンが消えたあとは、存在しないスキャンを指すことがある。
--
--   audit_logs.user_id、finding_events.user_id、ai_transmissions.user_id（操作した利用者）:
--     利用者を消しても、監査ログと変更履歴には利用者の番号だけを残す（要件定義書 15章「アカウントを消したとき」。
--     store.DeleteUser）。送信ログ（ai_transmissions）は要件定義書に書かれていないが、0017 から外部キーが無く、
--     store.DeleteUser も消さないので、同じく番号だけが残る。どれも、消えた利用者を指すことがある。
--
--   ai_transmissions.finding_id: 検出結果を消しても、送った記録を残す（0017 のコメント）。
--
-- 子のテーブル（findings、ai_analyses、priority_judgements、finding_events）の project_id が、親の project_id と
-- 食い違わないことは、DB では守らない（複合の外部キーは入れない。アプリが常に親と同じ値を入れる）。
