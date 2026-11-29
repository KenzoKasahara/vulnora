import type { Me } from "./api";

// me は、テスト用のログインしている利用者を返す。
export function me(role: Me["role"]): Me {
  return {
    id: 1,
    organizationId: 1,
    username: "a@example.com",
    role,
    disabled: false,
    mustChangePassword: false,
    totpEnabled: false,
    recoveryCodesLeft: 0,
    createdAt: "2026-11-01T00:00:00Z",
    organization: { id: 1, name: "テスト組織" },
  };
}
