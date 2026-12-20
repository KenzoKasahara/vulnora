-- 監査ログに組織を持たせる（Issue #332。2026-12-02 に利用者と合意）。
--
-- 監査ログを画面で見せるとき、ログインしている管理者の組織のものだけを返すため。
-- 利用者やプロジェクトを消すと、あとから組織を引けなくなるので、書き込むときに決めて残す（store.AddAuditLog）。
-- 操作した人の組織、無ければ対象（プロジェクト、スキャン、検出結果など）の組織を入れる。
-- どちらでも決まらないもの（鍵の入れ替え、いないメールアドレスでのログインの失敗など）は NULL にする。
--
-- 既存の行は、既定の組織（id = 1）で埋める。①②の DB には組織 1 しか無いため。
-- 組織を消す処理は無いので、projects と同じく、参照されている組織は消せない（既定の NO ACTION）。
ALTER TABLE audit_logs ADD COLUMN organization_id BIGINT REFERENCES organizations(id);
UPDATE audit_logs SET organization_id = 1;
CREATE INDEX idx_audit_logs_org ON audit_logs(organization_id, id);
