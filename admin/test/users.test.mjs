import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";
import {
  anonymousAreaLevel,
  countUsersByRole,
  demoUsersData,
  filterUsers,
  hasElevatedAnonymousRole,
  isLastActiveAdmin,
  summarizeUsers,
} from "../app/users/model.ts";

test("summarizeUsers and countUsersByRole count multi-role users accurately", () => {
  const data = demoUsersData();
  deepEqual(summarizeUsers(data.users), { total: 5, active: 4, disabled: 1 });
  deepEqual(countUsersByRole(data.users), {
    admin: 1,
    repository_manager: 3,
    service_tree_manager: 2,
  });
});

test("filterUsers supports username search, role, and status filters", () => {
  const { users } = demoUsersData();
  deepEqual(
    filterUsers(users, { search: "HOFF" }).map((u) => u.username),
    ["k.hoffmann"],
  );
  deepEqual(
    filterUsers(users, { role: "service_tree_manager" }).map((u) => u.username),
    ["s.klein", "k.hoffmann"],
  );
  deepEqual(
    filterUsers(users, { role: "repository_manager", status: "disabled" }).map((u) => u.username),
    ["ci-deploy"],
  );
  deepEqual(
    filterUsers(users, { role: "admin", status: "disabled" }),
    [],
  );
});

test("isLastActiveAdmin protects the sole active administrator", () => {
  const { users } = demoUsersData();
  equal(isLastActiveAdmin(users, "admin"), true);
  equal(isLastActiveAdmin(users, "m.weber"), false);

  const withSecondDisabledAdmin = [
    ...users,
    { ...users[0], username: "backup-admin", status: "disabled" },
  ];
  equal(isLastActiveAdmin(withSecondDisabledAdmin, "admin"), true);

  const withSecondActiveAdmin = [
    ...users,
    { ...users[0], username: "backup-admin", status: "active" },
  ];
  equal(isLastActiveAdmin(withSecondActiveAdmin, "admin"), false);
});

test("anonymousAreaLevel reflects enabled state and assigned roles", () => {
  equal(anonymousAreaLevel({ enabled: false, roles: ["read_only"] }, "repositories"), "none");
  equal(anonymousAreaLevel({ enabled: true, roles: [] }, "repositories"), "none");

  equal(anonymousAreaLevel({ enabled: true, roles: ["read_only"] }, "repositories"), "read");
  equal(anonymousAreaLevel({ enabled: true, roles: ["read_only"] }, "infrastructure"), "read");
  equal(anonymousAreaLevel({ enabled: true, roles: ["read_only"] }, "tokens"), "none");
  equal(anonymousAreaLevel({ enabled: true, roles: ["read_only"] }, "users"), "none");

  equal(anonymousAreaLevel({ enabled: true, roles: ["repository_manager"] }, "mirror"), "manage");
  equal(anonymousAreaLevel({ enabled: true, roles: ["repository_manager"] }, "infrastructure"), "read");
  equal(anonymousAreaLevel({ enabled: true, roles: ["repository_manager"] }, "statistics"), "read");
  equal(anonymousAreaLevel({ enabled: true, roles: ["repository_manager"] }, "tokens"), "none");

  equal(anonymousAreaLevel({ enabled: true, roles: ["service_tree_manager"] }, "infrastructure"), "manage");
  equal(anonymousAreaLevel({ enabled: true, roles: ["service_tree_manager"] }, "mirror"), "read");
  equal(anonymousAreaLevel({ enabled: true, roles: ["service_tree_manager"] }, "users"), "none");

  equal(anonymousAreaLevel({ enabled: true, roles: ["admin"] }, "users"), "full");
  equal(anonymousAreaLevel({ enabled: true, roles: ["admin"] }, "statistics"), "full");
  equal(anonymousAreaLevel({ enabled: true, roles: ["admin"] }, "tokens"), "none");
});

test("hasElevatedAnonymousRole flags write and admin roles", () => {
  equal(hasElevatedAnonymousRole(["read_only"]), false);
  equal(hasElevatedAnonymousRole([]), false);
  equal(hasElevatedAnonymousRole(["read_only", "repository_manager"]), true);
  equal(hasElevatedAnonymousRole(["service_tree_manager"]), true);
  equal(hasElevatedAnonymousRole(["admin"]), true);
});
