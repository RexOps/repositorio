export type UserRole = "admin" | "repository_manager" | "service_tree_manager";
export type AnonymousRole = "read_only" | UserRole;
export type UserStatus = "active" | "disabled";

export type UserRecord = {
  username: string;
  roles: UserRole[];
  status: UserStatus;
  locked: boolean;
  apiTokenCount: number;
  lastLoginAt: string | null;
  createdAt: string;
};

export type AnonymousConfig = {
  enabled: boolean;
  roles: AnonymousRole[];
};

export type UsersPayload = {
  users: UserRecord[];
  anonymous: AnonymousConfig;
  username: string;
};

export type PermissionLevel = "full" | "fullAll" | "manage" | "read" | "own" | "none";

export type MatrixAreaKey =
  | "repositories"
  | "mirror"
  | "registry"
  | "statistics"
  | "security"
  | "infrastructure"
  | "tokens"
  | "users";

export type MatrixArea = {
  key: MatrixAreaKey;
  admin: PermissionLevel;
  repository_manager: PermissionLevel;
  service_tree_manager: PermissionLevel;
};

export const ASSIGNABLE_ROLES: readonly UserRole[] = [
  "admin",
  "repository_manager",
  "service_tree_manager",
] as const;

export const ANONYMOUS_ROLES: readonly AnonymousRole[] = [
  "read_only",
  "repository_manager",
  "service_tree_manager",
  "admin",
] as const;

export const PERMISSION_AREAS: readonly MatrixArea[] = [
  { key: "repositories", admin: "full", repository_manager: "manage", service_tree_manager: "read" },
  { key: "mirror", admin: "full", repository_manager: "manage", service_tree_manager: "read" },
  { key: "registry", admin: "full", repository_manager: "manage", service_tree_manager: "read" },
  { key: "statistics", admin: "full", repository_manager: "read", service_tree_manager: "read" },
  { key: "security", admin: "full", repository_manager: "manage", service_tree_manager: "read" },
  { key: "infrastructure", admin: "full", repository_manager: "read", service_tree_manager: "manage" },
  { key: "tokens", admin: "fullAll", repository_manager: "own", service_tree_manager: "own" },
  { key: "users", admin: "full", repository_manager: "none", service_tree_manager: "none" },
] as const;

export function summarizeUsers(users: readonly UserRecord[]) {
  let active = 0;
  let disabled = 0;
  for (const user of users) {
    if (user.status === "active") active++;
    else disabled++;
  }
  return { total: users.length, active, disabled };
}

export function filterUsers(
  users: readonly UserRecord[],
  criteria: { search?: string; role?: UserRole | ""; status?: UserStatus | "" },
): UserRecord[] {
  const term = (criteria.search ?? "").trim().toLowerCase();
  const role = criteria.role ?? "";
  const status = criteria.status ?? "";

  return users.filter((user) => {
    if (term && !user.username.toLowerCase().includes(term)) return false;
    if (role && !user.roles.includes(role)) return false;
    if (status && user.status !== status) return false;
    return true;
  });
}

export function countUsersByRole(users: readonly UserRecord[]): Record<UserRole, number> {
  const counts: Record<UserRole, number> = {
    admin: 0,
    repository_manager: 0,
    service_tree_manager: 0,
  };
  for (const user of users) {
    for (const role of user.roles) {
      counts[role]++;
    }
  }
  return counts;
}

export function isLastActiveAdmin(users: readonly UserRecord[], username: string): boolean {
  const activeAdmins = users.filter((user) => user.status === "active" && user.roles.includes("admin"));
  return activeAdmins.length === 1 && activeAdmins[0].username === username;
}

export function anonymousAreaLevel(anonymous: AnonymousConfig, areaKey: MatrixAreaKey): PermissionLevel {
  if (!anonymous.enabled || anonymous.roles.length === 0) return "none";
  if (areaKey === "tokens") return "none";

  const has = new Set<AnonymousRole>(anonymous.roles);
  if (has.has("admin")) return "full";
  if (areaKey === "users") return "none";
  if (areaKey === "infrastructure") {
    return has.has("service_tree_manager") ? "manage" : "read";
  }
  if (areaKey === "statistics") {
    return "read";
  }
  return has.has("repository_manager") ? "manage" : "read";
}

export function hasElevatedAnonymousRole(roles: readonly AnonymousRole[]): boolean {
  return roles.some((role) => role === "admin" || role === "repository_manager" || role === "service_tree_manager");
}

export function demoUsersData(): UsersPayload {
  return {
    username: "admin",
    anonymous: {
      enabled: true,
      roles: ["read_only"],
    },
    users: [
      {
        username: "admin",
        roles: ["admin"],
        status: "active",
        locked: false,
        apiTokenCount: 2,
        lastLoginAt: "2026-12-21T18:42:00Z",
        createdAt: "2026-11-01T08:00:00Z",
      },
      {
        username: "m.weber",
        roles: ["repository_manager"],
        status: "active",
        locked: false,
        apiTokenCount: 1,
        lastLoginAt: "2026-12-21T15:10:00Z",
        createdAt: "2026-11-12T10:15:00Z",
      },
      {
        username: "s.klein",
        roles: ["service_tree_manager"],
        status: "active",
        locked: false,
        apiTokenCount: 3,
        lastLoginAt: "2026-12-20T09:28:00Z",
        createdAt: "2026-11-18T11:30:00Z",
      },
      {
        username: "k.hoffmann",
        roles: ["repository_manager", "service_tree_manager"],
        status: "active",
        locked: false,
        apiTokenCount: 0,
        lastLoginAt: "2026-12-19T17:05:00Z",
        createdAt: "2026-11-22T14:20:00Z",
      },
      {
        username: "ci-deploy",
        roles: ["repository_manager"],
        status: "disabled",
        locked: false,
        apiTokenCount: 0,
        lastLoginAt: "2026-11-30T06:14:00Z",
        createdAt: "2026-10-05T07:00:00Z",
      },
    ],
  };
}
