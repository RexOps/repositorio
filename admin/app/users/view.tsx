"use client";

import {
  AlertTriangle,
  Check,
  Eye,
  KeyRound,
  Lock,
  Plus,
  Search,
  User,
  X,
} from "lucide-react";
import { useFormatter, useTranslations } from "next-intl";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useActionState, useEffect, useRef, useState } from "react";
import {
  createUser,
  deleteUser,
  saveAnonymousConfig,
  toggleUserStatus,
  updateUser,
  type UserActionState,
} from "./actions";
import {
  ANONYMOUS_ROLES,
  ASSIGNABLE_ROLES,
  PERMISSION_AREAS,
  anonymousAreaLevel,
  countUsersByRole,
  filterUsers,
  hasElevatedAnonymousRole,
  isLastActiveAdmin,
  summarizeUsers,
  type AnonymousConfig,
  type AnonymousRole,
  type PermissionLevel,
  type UserRecord,
  type UserRole,
  type UserStatus,
  type UsersPayload,
} from "./model";

const card = "rounded-lg border border-line bg-white";
const inputClass = "h-10 rounded-md border border-line bg-white px-3 text-sm text-ink focus:border-brand focus:outline-none";
const primaryButton = "inline-flex h-9 items-center justify-center gap-1.5 rounded-md bg-brand px-3.5 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-50";
const secondaryButton = "inline-flex h-9 items-center justify-center gap-1.5 rounded-md border border-line bg-white px-3.5 text-sm font-medium text-ink hover:bg-canvas disabled:opacity-50";
const dangerOutlineButton = "inline-flex h-9 items-center justify-center gap-1.5 rounded-md border border-red-200 bg-white px-3.5 text-sm font-medium text-red-700 hover:bg-red-50 disabled:opacity-50";

const roleBadgeClass: Record<UserRole, string> = {
  admin: "bg-[#1e5a28] text-white",
  repository_manager: "bg-[#e8eef8] text-[#2b4372]",
  service_tree_manager: "bg-[#e4efe9] text-[#20513c]",
};

function RoleBadge({ role, label }: { role: UserRole; label: string }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium whitespace-nowrap ${roleBadgeClass[role]}`}>
      {label}
    </span>
  );
}

function StatusBadge({ status, label }: { status: UserStatus; label: string }) {
  const styles = status === "active"
    ? "bg-mint text-brand-strong"
    : "bg-red-100 text-red-800";
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium whitespace-nowrap ${styles}`}>
      {label}
    </span>
  );
}

function PermissionPill({ level, label }: { level: PermissionLevel; label: string }) {
  if (level === "none") {
    return (
      <span className="inline-flex items-center gap-1 text-xs whitespace-nowrap text-muted/80">
        <span aria-hidden="true">—</span> {label}
      </span>
    );
  }
  if (level === "full" || level === "fullAll") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-mint px-2.5 py-0.5 text-xs font-medium whitespace-nowrap text-[#186125]">
        <Check size={12} aria-hidden="true" /> {label}
      </span>
    );
  }
  if (level === "manage") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-[#e8f0e7] px-2.5 py-0.5 text-xs font-medium whitespace-nowrap text-[#2a542f]">
        <Check size={12} aria-hidden="true" /> {label}
      </span>
    );
  }
  if (level === "own") {
    return (
      <span className="inline-flex items-center rounded-full border border-line bg-white px-2.5 py-0.5 text-xs font-medium whitespace-nowrap text-ink">
        {label}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-[#f1f3f1] px-2.5 py-0.5 text-xs font-medium whitespace-nowrap text-[#374151]">
      <Eye size={12} aria-hidden="true" /> {label}
    </span>
  );
}

function StatusSwitch({
  checked,
  onChange,
  disabled,
  label,
  id,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label: string;
  id: string;
}) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand disabled:cursor-not-allowed disabled:opacity-50 ${
        checked ? "bg-brand" : "bg-[#cbd2cb]"
      }`}
    >
      <span
        className={`inline-block size-4.5 rounded-full bg-white shadow transition-transform ${
          checked ? "translate-x-[22px]" : "translate-x-1"
        }`}
      />
    </button>
  );
}

function AnonymousCard({
  config,
  editable,
  sectionRef,
}: {
  config: AnonymousConfig;
  editable: boolean;
  sectionRef: React.RefObject<HTMLElement | null>;
}) {
  const t = useTranslations("users");
  const router = useRouter();
  const [enabled, setEnabled] = useState(config.enabled);
  const [selectedRoles, setSelectedRoles] = useState<AnonymousRole[]>(config.roles);
  const [state, submit, pending] = useActionState<UserActionState, FormData>(saveAnonymousConfig, {});

  useEffect(() => {
    setEnabled(config.enabled);
    setSelectedRoles(config.roles);
  }, [config.enabled, config.roles]);

  useEffect(() => {
    if (state.ok) router.refresh();
  }, [state.ok, router]);

  function toggleRole(role: AnonymousRole) {
    setSelectedRoles((current) =>
      current.includes(role)
        ? current.filter((item) => item !== role)
        : ANONYMOUS_ROLES.filter((item) => item === role || current.includes(item)),
    );
  }

  const elevated = hasElevatedAnonymousRole(selectedRoles);

  return (
    <section
      ref={sectionRef}
      aria-labelledby="anonymous-card-heading"
      className={`${card} overflow-hidden border-l-4 border-l-brand`}
    >
      <form action={submit}>
        <input type="hidden" name="enabled" value={enabled ? "true" : "false"} />
        {selectedRoles.map((role) => (
          <input key={role} type="hidden" name="roles" value={role} />
        ))}

        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-line bg-[#fafafa] px-5 py-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <User size={16} className="text-muted" aria-hidden="true" />
              <h2 id="anonymous-card-heading" className="font-mono text-sm font-semibold text-ink">
                anonymous
              </h2>
              <span className="inline-flex items-center rounded bg-canvas px-2 py-0.5 text-xs font-medium text-muted ring-1 ring-line">
                {t("anonymous.systemBadge")}
              </span>
              <span className="inline-flex items-center gap-1 text-xs text-muted">
                <Lock size={12} aria-hidden="true" /> {t("anonymous.notDeletable")}
              </span>
            </div>
            <p className="mt-1.5 text-sm text-muted">{t("anonymous.description")}</p>
          </div>
          <div className="flex flex-col items-end gap-1">
            <div className="flex items-center gap-2.5">
              <label htmlFor="anonymous-enabled-switch" className="text-sm font-medium text-ink">
                {t("anonymous.enabledLabel")}
              </label>
              <StatusSwitch
                id="anonymous-enabled-switch"
                checked={enabled}
                onChange={setEnabled}
                disabled={!editable}
                label={t("anonymous.enabledLabel")}
              />
            </div>
            <p className="text-right text-xs text-muted">{t("anonymous.disableHint")}</p>
          </div>
        </div>

        <div className="grid gap-4 px-5 py-4">
          <div>
            <p className="mb-2.5 text-sm font-medium text-ink">{t("anonymous.rolesHeading")}</p>
            <div className="flex flex-wrap gap-2.5">
              {ANONYMOUS_ROLES.map((role) => {
                const checked = selectedRoles.includes(role);
                return (
                  <label
                    key={role}
                    className={`inline-flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 text-sm font-medium transition-colors ${
                      checked
                        ? "border-brand bg-mint text-brand-strong"
                        : "border-line bg-white text-ink hover:bg-canvas"
                    } ${!editable ? "cursor-default opacity-80" : ""}`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={!editable}
                      onChange={() => toggleRole(role)}
                      className="size-4 accent-brand"
                    />
                    <span>{t(`roles.${role}.name`)}</span>
                  </label>
                );
              })}
            </div>
          </div>

          <div
            role="note"
            className={`flex items-start gap-2 rounded-md border px-3 py-2.5 text-xs ${
              elevated && enabled
                ? "border-amber-300 bg-amber-50 text-amber-950"
                : "border-amber-200 bg-[#fffbeb] text-amber-900"
            }`}
          >
            <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
            <span>
              {elevated && enabled ? t("anonymous.elevatedWarning") : t("anonymous.securityHint")}
            </span>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-h-5 text-sm">
              {state.error && <p role="alert" className="text-red-800">{state.error}</p>}
              {state.notice && !state.error && <p role="status" className="text-brand-strong">{state.notice}</p>}
              {!editable && <p className="text-xs text-muted">{t("demoNotice")}</p>}
            </div>
            {editable && (
              <button type="submit" disabled={pending} className={primaryButton}>
                {pending ? t("saving") : t("saveChanges")}
              </button>
            )}
          </div>
        </div>
      </form>
    </section>
  );
}

function RowStatusAction({
  user,
  disabled,
  disabledReason,
}: {
  user: UserRecord;
  disabled: boolean;
  disabledReason?: string;
}) {
  const t = useTranslations("users");
  const router = useRouter();
  const [state, submit, pending] = useActionState<UserActionState, FormData>(toggleUserStatus, {});

  useEffect(() => {
    if (state.ok) router.refresh();
  }, [state.ok, router]);

  const willDisable = user.status === "active";

  return (
    <form action={submit} className="inline">
      <input type="hidden" name="username" value={user.username} />
      <input type="hidden" name="disabled" value={willDisable ? "true" : "false"} />
      <button
        type="submit"
        disabled={disabled || pending}
        title={disabledReason}
        className="text-xs font-medium text-ink hover:text-brand-strong disabled:cursor-not-allowed disabled:text-muted/60"
      >
        {willDisable ? t("table.disable") : t("table.enable")}
      </button>
      {state.error && <span role="alert" className="ml-2 text-xs text-red-800">{state.error}</span>}
    </form>
  );
}

function UserDrawer({
  mode,
  user,
  users,
  currentUsername,
  editable,
  onClose,
}: {
  mode: "create" | "edit" | null;
  user: UserRecord | null;
  users: readonly UserRecord[];
  currentUsername: string;
  editable: boolean;
  onClose: () => void;
}) {
  const t = useTranslations("users");
  const router = useRouter();
  const dialogRef = useRef<HTMLDialogElement>(null);

  const isEdit = mode === "edit" && user !== null;
  const isSelf = isEdit && user.username === currentUsername;
  const isProtectedAdmin = isEdit && isLastActiveAdmin(users, user.username);
  const cannotDisableOrDelete = isSelf || isProtectedAdmin;

  const [selectedRoles, setSelectedRoles] = useState<UserRole[]>(["repository_manager"]);
  const [isActive, setIsActive] = useState(true);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const [createState, createSubmit, createPending] = useActionState<UserActionState, FormData>(createUser, {});
  const [updateState, updateSubmit, updatePending] = useActionState<UserActionState, FormData>(updateUser, {});
  const [deleteState, deleteSubmit, deletePending] = useActionState<UserActionState, FormData>(deleteUser, {});

  const formAction = isEdit ? updateSubmit : createSubmit;
  const formState = isEdit ? updateState : createState;
  const formPending = isEdit ? updatePending : createPending;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (mode !== null) {
      if (mode === "edit" && user) {
        setSelectedRoles(user.roles);
        setIsActive(user.status === "active");
      } else {
        setSelectedRoles(["repository_manager"]);
        setIsActive(true);
      }
      setConfirmDelete(false);
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [mode, user]);

  useEffect(() => {
    if (createState.ok && mode === "create") {
      router.refresh();
      onClose();
    }
  }, [createState.ok, mode, router, onClose]);

  useEffect(() => {
    if (updateState.ok && mode === "edit") {
      router.refresh();
      onClose();
    }
  }, [updateState.ok, mode, router, onClose]);

  useEffect(() => {
    if (deleteState.ok && mode === "edit") {
      router.refresh();
      onClose();
    }
  }, [deleteState.ok, mode, router, onClose]);

  function toggleRole(role: UserRole) {
    setSelectedRoles((current) =>
      current.includes(role)
        ? current.filter((item) => item !== role)
        : ASSIGNABLE_ROLES.filter((item) => item === role || current.includes(item)),
    );
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="user-drawer-title"
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
      className="fixed inset-y-0 right-0 left-auto m-0 h-dvh max-h-none w-full max-w-[520px] border-l border-line bg-white p-0 text-ink shadow-xl backdrop:bg-[#182019]/30 open:flex open:flex-col"
    >
      {mode !== null && (
        <div className="flex h-full flex-col">
          <div className="flex items-start justify-between gap-3 border-b border-line bg-white px-6 py-4">
            <div>
              <h2 id="user-drawer-title" className="text-xl font-semibold tracking-tight text-ink">
                {isEdit ? t("drawer.editTitle") : t("drawer.createTitle")}
              </h2>
              {isEdit && user && (
                <div className="mt-1 flex items-center gap-2">
                  <span className="font-mono text-sm text-muted">{user.username}</span>
                  <StatusBadge
                    status={user.status}
                    label={t(`status.${user.status}`)}
                  />
                </div>
              )}
            </div>
            <button
              type="button"
              aria-label={t("drawer.closeAria")}
              onClick={onClose}
              className="rounded-md p-1.5 text-muted hover:bg-canvas hover:text-ink"
            >
              <X size={18} aria-hidden="true" />
            </button>
          </div>

          <form
            id="user-drawer-form"
            key={`${mode}-${user?.username ?? "new"}`}
            action={formAction}
            className="flex min-h-0 flex-1 flex-col"
          >
            <div className="grid flex-1 content-start gap-5 overflow-y-auto px-6 py-5">
              <section className="grid gap-3">
                <h3 className="text-sm font-semibold text-ink">{t("drawer.accountSection")}</h3>
                <label className="grid gap-1.5 text-sm font-medium text-ink">
                  <span>{t("drawer.usernameLabel")}</span>
                  <input
                    type="text"
                    name="username"
                    defaultValue={isEdit && user ? user.username : ""}
                    readOnly={isEdit}
                    required
                    minLength={3}
                    maxLength={64}
                    autoCapitalize="none"
                    spellCheck={false}
                    placeholder={t("drawer.usernamePlaceholder")}
                    className={`${inputClass} font-mono ${isEdit ? "bg-canvas text-muted" : ""}`}
                  />
                  <span className="text-xs font-normal text-muted">{t("drawer.usernameHint")}</span>
                </label>

                <input type="hidden" name="status" value={isActive ? "active" : "disabled"} />
                <div className="flex items-start justify-between gap-4 pt-1">
                  <div>
                    <label htmlFor="drawer-status-switch" className="text-sm font-medium text-ink">
                      {t("drawer.statusLabel")}
                    </label>
                    <p className="mt-0.5 text-xs text-muted">{t("drawer.statusHint")}</p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <span className="text-sm font-medium text-ink">
                      {isActive ? t("status.active") : t("status.disabled")}
                    </span>
                    <StatusSwitch
                      id="drawer-status-switch"
                      checked={isActive}
                      onChange={setIsActive}
                      disabled={!editable || cannotDisableOrDelete}
                      label={t("drawer.statusLabel")}
                    />
                  </div>
                </div>
              </section>

              <hr className="border-line" />

              <section className="grid gap-2.5">
                <h3 className="text-sm font-semibold text-ink">{t("drawer.rolesSection")}</h3>
                {selectedRoles.map((role) => (
                  <input key={role} type="hidden" name="roles" value={role} />
                ))}
                <div className="grid gap-2">
                  {ASSIGNABLE_ROLES.map((role) => {
                    const checked = selectedRoles.includes(role);
                    const lockedAdminRole = isEdit && role === "admin" && (isSelf || isProtectedAdmin) && checked;
                    return (
                      <label
                        key={role}
                        className={`flex items-start gap-3 rounded-lg border p-3 transition-colors ${
                          checked
                            ? "border-brand bg-mint/60"
                            : "border-line bg-white hover:bg-canvas/70"
                        } ${lockedAdminRole || !editable ? "cursor-not-allowed opacity-85" : "cursor-pointer"}`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={!editable || lockedAdminRole}
                          onChange={() => toggleRole(role)}
                          className="mt-0.5 size-4 accent-brand"
                        />
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-ink">{t(`roles.${role}.name`)}</div>
                          <div className="mt-0.5 text-xs text-muted">{t(`roles.${role}.description`)}</div>
                        </div>
                      </label>
                    );
                  })}
                </div>
                <p className="text-xs text-muted">{t("drawer.rolesHint")}</p>
              </section>

              <hr className="border-line" />

              <section className="grid gap-3">
                <h3 className="text-sm font-semibold text-ink">
                  {isEdit ? t("drawer.passwordResetSection") : t("drawer.passwordSection")}
                </h3>
                <div className="grid gap-3 sm:grid-cols-2">
                  <label className="grid gap-1.5 text-sm font-medium text-ink">
                    <span>{t("drawer.newPassword")}</span>
                    <input
                      type="password"
                      name="password"
                      autoComplete="new-password"
                      required={!isEdit}
                      minLength={isEdit ? undefined : 12}
                      maxLength={256}
                      placeholder={isEdit ? t("drawer.keepPasswordPlaceholder") : t("drawer.passwordPlaceholder")}
                      className={inputClass}
                    />
                  </label>
                  <label className="grid gap-1.5 text-sm font-medium text-ink">
                    <span>{t("drawer.confirmPassword")}</span>
                    <input
                      type="password"
                      name="confirmPassword"
                      autoComplete="new-password"
                      required={!isEdit}
                      minLength={isEdit ? undefined : 12}
                      maxLength={256}
                      placeholder={t("drawer.confirmPasswordPlaceholder")}
                      className={inputClass}
                    />
                  </label>
                </div>
                <p className="text-xs text-muted">{t("drawer.passwordHint")}</p>
                {isEdit && (
                  <label className="inline-flex items-center gap-2 text-xs text-ink">
                    <input
                      type="checkbox"
                      name="revokeSessions"
                      defaultChecked
                      className="size-4 accent-brand"
                    />
                    <span>{t("drawer.revokeSessions")}</span>
                  </label>
                )}
              </section>

              {isEdit && user && (
                <>
                  <hr className="border-line" />
                  <section className="grid gap-2">
                    <h3 className="text-sm font-semibold text-ink">{t("drawer.apiTokensSection")}</h3>
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line bg-canvas px-3 py-2.5 text-xs">
                      <span className="inline-flex items-center gap-2 text-muted">
                        <KeyRound size={14} aria-hidden="true" />
                        <span>
                          {t("drawer.apiTokenCount", { count: user.apiTokenCount, username: user.username })}
                        </span>
                      </span>
                      <Link href="/tokens" className="font-medium text-brand-strong hover:underline">
                        {t("drawer.openTokens")}
                      </Link>
                    </div>
                  </section>
                </>
              )}

              {(formState.error || deleteState.error) && (
                <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800">
                  {formState.error || deleteState.error}
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line bg-[#fafafa] px-6 py-3.5">
              <div>
                {isEdit && user && (
                  confirmDelete ? (
                    <div className="flex items-center gap-2">
                      <button
                        type="submit"
                        form="user-drawer-delete-form"
                        disabled={deletePending}
                        className="inline-flex h-9 items-center justify-center rounded-md bg-red-700 px-3 text-xs font-medium text-white hover:bg-red-800 disabled:opacity-50"
                      >
                        {deletePending ? t("drawer.deleting") : t("drawer.confirmDelete")}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmDelete(false)}
                        className="text-xs font-medium text-muted hover:text-ink"
                      >
                        {t("drawer.cancel")}
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      disabled={!editable || cannotDisableOrDelete}
                      title={isSelf ? t("protected.self") : isProtectedAdmin ? t("protected.lastAdmin") : undefined}
                      onClick={() => setConfirmDelete(true)}
                      className={dangerOutlineButton}
                    >
                      {t("drawer.deleteUser")}
                    </button>
                  )
                )}
              </div>
              <div className="flex items-center gap-2.5">
                <button type="button" onClick={onClose} className={secondaryButton}>
                  {t("drawer.cancel")}
                </button>
                {editable && (
                  <button type="submit" disabled={formPending} className={primaryButton}>
                    {formPending
                      ? t("saving")
                      : isEdit
                        ? t("saveChanges")
                        : t("drawer.createSubmit")}
                  </button>
                )}
              </div>
            </div>
          </form>

          {isEdit && user && (
            <form id="user-drawer-delete-form" action={deleteSubmit} className="hidden">
              <input type="hidden" name="username" value={user.username} />
            </form>
          )}
        </div>
      )}
    </dialog>
  );
}

function RolesMatrixTab({
  users,
  anonymous,
  onConfigureAnonymous,
}: {
  users: readonly UserRecord[];
  anonymous: AnonymousConfig;
  onConfigureAnonymous: () => void;
}) {
  const t = useTranslations("users");
  const roleCounts = countUsersByRole(users);
  const anonRoleSummary = anonymous.enabled && anonymous.roles.length > 0
    ? anonymous.roles.map((role) => t(`roles.${role}.name`)).join(", ")
    : t("anonymous.disabledLabel");

  return (
    <div className="grid gap-6">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {ASSIGNABLE_ROLES.map((role) => (
          <section key={role} className={`${card} p-5`}>
            <div className="flex items-start justify-between gap-2">
              <h2 className="text-base font-semibold text-ink">{t(`roles.${role}.name`)}</h2>
              <span className="inline-flex shrink-0 items-center rounded-full bg-canvas px-2.5 py-0.5 text-xs font-medium whitespace-nowrap text-muted ring-1 ring-line">
                {t("matrix.userCount", { count: roleCounts[role] })}
              </span>
            </div>
            <p className="mt-2.5 text-sm text-muted">{t(`roles.${role}.shortDescription`)}</p>
          </section>
        ))}

        <section className={`${card} p-5`}>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="font-mono text-base font-semibold text-ink">anonymous</h2>
            <span className="inline-flex shrink-0 items-center rounded bg-canvas px-2 py-0.5 text-xs font-medium whitespace-nowrap text-muted ring-1 ring-line">
              {t("anonymous.systemBadge")}
            </span>
          </div>
          <div className="mt-2">
            <StatusBadge
              status={anonymous.enabled ? "active" : "disabled"}
              label={anonymous.enabled ? t("status.active") : t("anonymous.disabledLabel")}
            />
          </div>
          <p className="mt-2 text-sm text-muted">
            {t("matrix.anonymousSummary", { roles: anonRoleSummary })}
          </p>
          <button
            type="button"
            onClick={onConfigureAnonymous}
            className="mt-3 text-sm font-medium text-brand-strong hover:underline"
          >
            {t("matrix.configureAnonymous")}
          </button>
        </section>
      </div>

      <section className={`${card} overflow-hidden`}>
        <div className="border-b border-line px-5 py-4">
          <h2 className="text-base font-semibold text-ink">{t("matrix.heading")}</h2>
          <p className="mt-1 text-sm text-muted">{t("matrix.subtitle")}</p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-line bg-[#fafafa] text-xs font-medium text-muted">
                <th className="px-5 py-3">{t("matrix.columns.area")}</th>
                <th className="px-4 py-3 whitespace-nowrap">{t("roles.admin.name")}</th>
                <th className="px-4 py-3 whitespace-nowrap">{t("roles.repository_manager.name")}</th>
                <th className="px-4 py-3 whitespace-nowrap">{t("roles.service_tree_manager.name")}</th>
                <th className="px-4 py-3 whitespace-nowrap">
                  {t("matrix.columns.anonymous", { roles: anonRoleSummary })}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {PERMISSION_AREAS.map((area) => {
                const anonLevel = anonymousAreaLevel(anonymous, area.key);
                return (
                  <tr key={area.key} className="h-11">
                    <td className="px-5 py-2.5 font-medium text-ink">{t(`matrix.areas.${area.key}`)}</td>
                    <td className="px-4 py-2.5">
                      <PermissionPill level={area.admin} label={t(`matrix.levels.${area.admin}`)} />
                    </td>
                    <td className="px-4 py-2.5">
                      <PermissionPill level={area.repository_manager} label={t(`matrix.levels.${area.repository_manager}`)} />
                    </td>
                    <td className="px-4 py-2.5">
                      <PermissionPill level={area.service_tree_manager} label={t(`matrix.levels.${area.service_tree_manager}`)} />
                    </td>
                    <td className="px-4 py-2.5">
                      <PermissionPill level={anonLevel} label={t(`matrix.levels.${anonLevel}`)} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="border-t border-line bg-[#fafafa] px-5 py-3 text-xs text-muted">
          {t("matrix.legend")}
        </div>
      </section>
    </div>
  );
}

export function UsersView({
  data,
  currentUsername,
  editable,
  initialTab = "users",
}: {
  data: UsersPayload;
  currentUsername: string;
  editable: boolean;
  initialTab?: "users" | "roles";
}) {
  const t = useTranslations("users");
  const tCommon = useTranslations("common");
  const format = useFormatter();
  const router = useRouter();
  const anonymousCardRef = useRef<HTMLElement | null>(null);

  const [tab, setTab] = useState<"users" | "roles">(initialTab);
  const [search, setSearch] = useState("");
  const [roleFilter, setRoleFilter] = useState<UserRole | "">("");
  const [statusFilter, setStatusFilter] = useState<UserStatus | "">("");
  const [drawerMode, setDrawerMode] = useState<"create" | "edit" | null>(null);
  const [editingUser, setEditingUser] = useState<UserRecord | null>(null);
  const [confirmDeleteUser, setConfirmDeleteUser] = useState<string | null>(null);
  const [deleteState, deleteSubmit, deletePending] = useActionState<UserActionState, FormData>(deleteUser, {});

  useEffect(() => {
    if (deleteState.ok) {
      setConfirmDeleteUser(null);
      router.refresh();
    }
  }, [deleteState.ok, router]);

  const summary = summarizeUsers(data.users);
  const filtered = filterUsers(data.users, { search, role: roleFilter, status: statusFilter });

  const anonSummaryText = data.anonymous.enabled && data.anonymous.roles.length > 0
    ? `${t("status.active")} · ${data.anonymous.roles.map((role) => t(`roles.${role}.name`)).join(", ")}`
    : t("anonymous.disabledLabel");

  function formatStamp(value: string | null) {
    if (!value) return "—";
    const timestamp = format.dateTime(new Date(value), { dateStyle: "short", timeStyle: "short", timeZone: "UTC" });
    return tCommon("utcTimestamp", { timestamp });
  }

  function openCreate() {
    setEditingUser(null);
    setDrawerMode("create");
  }

  function openEdit(user: UserRecord) {
    setEditingUser(user);
    setDrawerMode("edit");
  }

  function closeDrawer() {
    setDrawerMode(null);
    setEditingUser(null);
  }

  function jumpToAnonymousConfig() {
    setTab("users");
    window.setTimeout(() => {
      anonymousCardRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 50);
  }

  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[27px] leading-tight font-bold tracking-tight text-ink">{t("title")}</h1>
          <p className="mt-1 text-sm text-muted">{t("subtitle")}</p>
        </div>
        {editable && (
          <button type="button" onClick={openCreate} className={primaryButton}>
            <Plus size={16} aria-hidden="true" /> {t("createButton")}
          </button>
        )}
      </div>

      <div role="tablist" aria-label={t("tabsAria")} className="-mt-2 flex flex-wrap gap-6 border-b border-line">
        {(["users", "roles"] as const).map((key) => {
          const active = tab === key;
          return (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(key)}
              className={`border-b-2 px-1 pb-2.5 text-sm font-medium transition-colors ${
                active
                  ? "border-brand text-brand-strong"
                  : "border-transparent text-muted hover:text-ink"
              }`}
            >
              {t(`tabs.${key}`)}
            </button>
          );
        })}
      </div>

      {tab === "users" ? (
        <div className="grid gap-6">
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <div className={`${card} p-4`}>
              <div className="text-xs font-medium text-muted">{t("kpi.total")}</div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-2xl font-bold text-ink tabular-nums">{format.number(summary.total)}</span>
                <span className="text-xs text-muted">{t("kpi.exclSystem")}</span>
              </div>
            </div>
            <div className={`${card} p-4`}>
              <div className="text-xs font-medium text-muted">{t("kpi.active")}</div>
              <div className="mt-2 font-mono text-2xl font-bold text-ink tabular-nums">{format.number(summary.active)}</div>
            </div>
            <div className={`${card} p-4`}>
              <div className="text-xs font-medium text-muted">{t("kpi.disabled")}</div>
              <div className="mt-2 font-mono text-2xl font-bold text-ink tabular-nums">{format.number(summary.disabled)}</div>
            </div>
            <div className={`${card} p-4`}>
              <div className="text-xs font-medium text-muted">{t("kpi.anonymous")}</div>
              <div className="mt-2.5">
                <span
                  className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${
                    data.anonymous.enabled ? "bg-mint text-brand-strong" : "bg-canvas text-muted ring-1 ring-line"
                  }`}
                >
                  {anonSummaryText}
                </span>
              </div>
            </div>
          </div>

          <AnonymousCard
            config={data.anonymous}
            editable={editable}
            sectionRef={anonymousCardRef}
          />

          <section className={`${card} overflow-hidden`}>
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
              <h2 className="text-base font-semibold text-ink">
                {t("table.heading", { count: format.number(data.users.length) })}
              </h2>
              <div className="flex flex-wrap items-center gap-2.5">
                <div className="relative">
                  <Search size={15} className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-muted" aria-hidden="true" />
                  <input
                    type="search"
                    value={search}
                    onChange={(event) => setSearch(event.target.value)}
                    aria-label={t("table.searchLabel")}
                    placeholder={t("table.searchPlaceholder")}
                    className={`${inputClass} w-56 pl-9`}
                  />
                </div>
                <select
                  value={roleFilter}
                  onChange={(event) => setRoleFilter(event.target.value as UserRole | "")}
                  aria-label={t("table.roleFilterLabel")}
                  className={inputClass}
                >
                  <option value="">{t("table.allRoles")}</option>
                  {ASSIGNABLE_ROLES.map((role) => (
                    <option key={role} value={role}>{t(`roles.${role}.name`)}</option>
                  ))}
                </select>
                <select
                  value={statusFilter}
                  onChange={(event) => setStatusFilter(event.target.value as UserStatus | "")}
                  aria-label={t("table.statusFilterLabel")}
                  className={inputClass}
                >
                  <option value="">{t("table.allStatuses")}</option>
                  <option value="active">{t("status.active")}</option>
                  <option value="disabled">{t("status.disabled")}</option>
                </select>
              </div>
            </div>

            {deleteState.error && (
              <p role="alert" className="border-b border-line bg-red-50 px-5 py-2.5 text-sm text-red-800">
                {deleteState.error}
              </p>
            )}

            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-line bg-[#fafafa] text-xs font-medium text-muted">
                    <th className="px-5 py-3">{t("table.columns.username")}</th>
                    <th className="px-4 py-3">{t("table.columns.roles")}</th>
                    <th className="px-4 py-3">{t("table.columns.status")}</th>
                    <th className="px-4 py-3 text-right whitespace-nowrap">{t("table.columns.apiTokens")}</th>
                    <th className="px-4 py-3 whitespace-nowrap">{t("table.columns.lastLogin")}</th>
                    <th className="px-5 py-3 text-right whitespace-nowrap">{t("table.columns.actions")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {filtered.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-5 py-6 text-center text-sm text-muted">
                        {t("table.noMatches")}
                      </td>
                    </tr>
                  ) : (
                    filtered.map((user) => {
                      const isSelf = user.username === currentUsername;
                      const isLastAdmin = isLastActiveAdmin(data.users, user.username);
                      const protectedReason = isSelf
                        ? t("protected.self")
                        : isLastAdmin
                          ? t("protected.lastAdmin")
                          : undefined;

                      return (
                        <tr key={user.username} className="h-12 align-middle">
                          <td className="px-5 py-2.5 font-mono text-sm font-medium text-ink">
                            {user.username}
                          </td>
                          <td className="px-4 py-2.5">
                            <div className="flex flex-wrap gap-1.5">
                              {user.roles.map((role) => (
                                <RoleBadge key={role} role={role} label={t(`roles.${role}.name`)} />
                              ))}
                            </div>
                          </td>
                          <td className="px-4 py-2.5">
                            <StatusBadge status={user.status} label={t(`status.${user.status}`)} />
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono text-sm text-ink tabular-nums">
                            {format.number(user.apiTokenCount)}
                          </td>
                          <td className="px-4 py-2.5 font-mono text-xs whitespace-nowrap text-muted tabular-nums">
                            {formatStamp(user.lastLoginAt)}
                          </td>
                          <td className="px-5 py-2.5 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-3">
                              <button
                                type="button"
                                onClick={() => openEdit(user)}
                                className="text-xs font-medium text-brand-strong hover:underline"
                              >
                                {t("table.edit")}
                              </button>
                              {editable && (
                                <>
                                  <RowStatusAction
                                    user={user}
                                    disabled={isSelf || isLastAdmin}
                                    disabledReason={protectedReason}
                                  />
                                  {confirmDeleteUser === user.username ? (
                                    <form action={deleteSubmit} className="inline-flex items-center gap-1.5">
                                      <input type="hidden" name="username" value={user.username} />
                                      <button
                                        type="submit"
                                        disabled={deletePending}
                                        className="text-xs font-semibold text-red-700 hover:underline disabled:opacity-50"
                                      >
                                        {t("drawer.confirmDelete")}
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() => setConfirmDeleteUser(null)}
                                        className="text-xs text-muted hover:text-ink"
                                      >
                                        {t("drawer.cancel")}
                                      </button>
                                    </form>
                                  ) : (
                                    <button
                                      type="button"
                                      disabled={isSelf || isLastAdmin}
                                      title={protectedReason}
                                      onClick={() => setConfirmDeleteUser(user.username)}
                                      className="text-xs font-medium text-red-700 hover:underline disabled:cursor-not-allowed disabled:text-muted/60"
                                    >
                                      {t("table.delete")}
                                    </button>
                                  )}
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      ) : (
        <RolesMatrixTab
          users={data.users}
          anonymous={data.anonymous}
          onConfigureAnonymous={jumpToAnonymousConfig}
        />
      )}

      <UserDrawer
        mode={drawerMode}
        user={editingUser}
        users={data.users}
        currentUsername={currentUsername}
        editable={editable}
        onClose={closeDrawer}
      />
    </div>
  );
}
