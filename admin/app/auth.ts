import "server-only";

import { adminOrigin, requestAdmin, sessionToken } from "./admin-api";

export type UserRole = "admin" | "repository_manager" | "service_tree_manager";
export type AnonymousRole = "read_only" | UserRole;
export type TokenScope = "infrastructure" | "repository" | "admin";

export type Permissions = {
  repositoriesRead: boolean;
  repositoriesManage: boolean;
  statisticsRead: boolean;
  statisticsManage: boolean;
  registryRead: boolean;
  registryManage: boolean;
  securityRead: boolean;
  securityManage: boolean;
  infrastructureRead: boolean;
  infrastructureManage: boolean;
  tokensAccess: boolean;
  tokensManageAll: boolean;
  usersManage: boolean;
};

export type Principal = {
  authenticated: boolean;
  isAnonymous: boolean;
  username: string;
  roles: AnonymousRole[];
  permissions: Permissions;
  allowedTokenScopes: TokenScope[];
  anonymousEnabled: boolean;
};

export type ResolvedAuth =
  | { status: "ok"; principal: Principal; token?: string }
  | { status: "unauthenticated"; expired: boolean; anonymousEnabled: boolean }
  | { status: "unconfigured" }
  | { status: "unavailable" };

const allPermissionKeys: (keyof Permissions)[] = [
  "repositoriesRead",
  "repositoriesManage",
  "statisticsRead",
  "statisticsManage",
  "registryRead",
  "registryManage",
  "securityRead",
  "securityManage",
  "infrastructureRead",
  "infrastructureManage",
  "tokensAccess",
  "tokensManageAll",
  "usersManage",
];

const validAnonymousRoles = new Set<string>(["read_only", "admin", "repository_manager", "service_tree_manager"]);
const validTokenScopes = new Set<string>(["infrastructure", "repository", "admin"]);

function isPrincipal(value: unknown): value is Principal {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Record<string, unknown>;
  if (typeof candidate.authenticated !== "boolean" ||
      typeof candidate.isAnonymous !== "boolean" ||
      typeof candidate.username !== "string" ||
      typeof candidate.anonymousEnabled !== "boolean") {
    return false;
  }
  if (!Array.isArray(candidate.roles) || !candidate.roles.every((role) => typeof role === "string" && validAnonymousRoles.has(role))) {
    return false;
  }
  if (!Array.isArray(candidate.allowedTokenScopes) || !candidate.allowedTokenScopes.every((scope) => typeof scope === "string" && validTokenScopes.has(scope))) {
    return false;
  }
  const perms = candidate.permissions;
  if (!perms || typeof perms !== "object") return false;
  return allPermissionKeys.every((key) => typeof (perms as Record<string, unknown>)[key] === "boolean");
}

export async function resolvePrincipal(): Promise<ResolvedAuth> {
  if (!adminOrigin()) return { status: "unconfigured" };
  const token = await sessionToken();

  try {
    const response = await requestAdmin("/session", undefined, token);
    if (response.ok) {
      const payload = await response.json();
      if (!isPrincipal(payload)) return { status: "unavailable" };
      return { status: "ok", principal: payload, token };
    }
    if (response.status === 401) {
      let anonymousEnabled = false;
      try {
        const body = await response.json();
        anonymousEnabled = Boolean(body?.anonymousEnabled);
      } catch {
        anonymousEnabled = false;
      }
      return { status: "unauthenticated", expired: Boolean(token), anonymousEnabled };
    }
    return { status: "unavailable" };
  } catch {
    return { status: "unavailable" };
  }
}
