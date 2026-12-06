"use client";

import { useTranslations } from "next-intl";
import { useRouter } from "next/navigation";
import { useActionState, useEffect, useState, type ReactNode } from "react";
import { runAdminAction } from "./management-actions";
import { initialMirrorDraft, mirrorPresetGroups, mirrorPresets, type MirrorDraft } from "./mirror-presets";
import type { MirrorDownload, Repository } from "./repositories";

export function ActionForm({ action, fields, label, children, danger }: {
  action: "mirror" | "mirrorDownload" | "operation" | "controlOperation" | "deleteTag" | "securitySource" | "osvCatalog";
  fields?: Record<string, string>;
  label: string;
  children?: ReactNode;
  danger?: boolean;
}) {
  const tCommon = useTranslations("common");
  const [state, submit, pending] = useActionState(runAdminAction, {});
  return (
    <form action={submit} className={children ? "grid gap-3" : "flex flex-wrap items-center gap-2"}>
      <input type="hidden" name="action" value={action} />
      {Object.entries(fields ?? {}).map(([key, value]) => <input type="hidden" name={key} value={value} key={key} />)}
      {children}
      <button type="submit" disabled={pending} className={`w-fit rounded-md px-3 py-2 text-sm font-medium disabled:opacity-70 ${danger
        ? "border border-red-200 bg-white text-red-800 hover:bg-red-50"
        : "bg-brand text-white hover:bg-brand-strong"}`}>
        {pending ? tCommon("processing") : label}
      </button>
      {state.error && <p role="alert" className="text-sm text-red-800">{state.error}</p>}
      {state.message && <p role="status" className="text-sm text-brand-strong">{state.message}</p>}
    </form>
  );
}

export function AutoRefresh({ active, intervalMs = 3500 }: { active: boolean; intervalMs?: number }) {
  const router = useRouter();
  useEffect(() => {
    if (!active) return;
    const interval = window.setInterval(() => router.refresh(), intervalMs);
    return () => window.clearInterval(interval);
  }, [active, intervalMs, router]);
  return null;
}

export const inputClass = "h-10 w-full rounded-md border border-line bg-white px-3 text-sm text-ink";

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className="grid gap-1.5 text-sm font-medium">{label}{children}</label>;
}

export function CopyValue({ value, label }: { value: string; label: string }) {
  const tCommon = useTranslations("common");
  const [status, setStatus] = useState<"" | "copied" | "unavailable">("");
  return <div className="flex flex-wrap items-center gap-2">
    <button type="button" className="rounded border border-line px-2 py-1 text-xs text-brand-strong hover:bg-canvas" onClick={async () => {
      try {
        await navigator.clipboard.writeText(value);
        setStatus("copied");
      } catch {
        setStatus("unavailable");
      }
    }}>{label}</button>
    <span role="status" className="text-xs text-muted">
      {status === "copied" ? tCommon("copied") : status === "unavailable" ? tCommon("copyUnavailable") : ""}
    </span>
  </div>;
}

export function SourceFields({ format, configured, ecosystem }: { format: string; configured: string; ecosystem?: string | null }) {
  const t = useTranslations("security");
  const [mode, setMode] = useState(configured === "osv" || configured === "updateinfo" ? configured : "");
  return <div className="grid gap-3 sm:grid-cols-2">
    <Field label={t("sourceField")}><select name="mode" value={mode} onChange={(event) => setMode(event.target.value)} className={inputClass}>
      <option value="">{t("disabled")}</option>
      <option value="osv">{t("osvLabel")}</option>
      {format !== "Apt" && <option value="updateinfo">{t("rpmUpdateinfo")}</option>}
    </select></Field>
    {mode === "osv" && <Field label={t("osvEcosystem")}><input name="ecosystem" required defaultValue={ecosystem ?? ""} placeholder="Debian:13" className={inputClass} /></Field>}
  </div>;
}

export function MirrorDownloadFields({ settings }: { settings?: MirrorDownload }) {
  const t = useTranslations("mirrors.download");
  return <div className="grid gap-3 sm:grid-cols-2">
    <Field label={t("ipFamily")}><select name="ipFamily" defaultValue={settings?.ipFamily ?? "default"} className={inputClass}>
      <option value="default">{t("ipDefault")}</option>
      <option value="both">{t("ipBoth")}</option>
      <option value="ipv4">{t("ipV4")}</option>
      <option value="ipv6">{t("ipV6")}</option>
    </select></Field>
    <Field label={t("timeout")}><input name="downloadTimeout" type="number" min={1} max={86400}
      defaultValue={settings?.timeout ?? ""} placeholder={settings ? String(settings.defaultTimeout) : t("timeoutPlaceholder")}
      className={inputClass} /></Field>
    <Field label={t("parallelism")}><input name="downloadParallelism" type="number" min={1} max={16}
      defaultValue={settings?.parallelism ?? ""} placeholder="1" className={inputClass} /></Field>
  </div>;
}

export function MirrorFields() {
  const t = useTranslations("mirrors.fields");
  const tPresets = useTranslations("mirrors.presets");
  const [presetName, setPresetName] = useState("");
  const [draft, setDraft] = useState(initialMirrorDraft);

  function choosePreset(name: string) {
    setPresetName(name);
    const preset = mirrorPresets.find((item) => item.name === name);
    setDraft(preset ? {
      ...initialMirrorDraft,
      name: preset.name,
      type: preset.type,
      url: preset.url,
      dist: preset.type === "Apt" ? preset.dist : "",
      ecosystem: preset.ecosystem,
    } : initialMirrorDraft);
  }

  function updateField(field: keyof MirrorDraft, value: string) {
    setDraft((current) => ({ ...current, [field]: value }));
  }

  return (
    <>
      <Field label={t("preset")}>
        <select value={presetName} onChange={(event) => choosePreset(event.target.value)} className={inputClass}>
          <option value="">{t("customSource")}</option>
          {mirrorPresetGroups.map(({ label, presets }) => (
            <optgroup key={label} label={label}>
              {presets.map((preset) => {
                const channel = preset.channelKey ? tPresets(`channels.${preset.channelKey}`) : preset.channelText;
                return (
                  <option key={preset.name} value={preset.name}>
                    {channel ? `${preset.versionLabel} · ${channel}` : preset.versionLabel}
                  </option>
                );
              })}
            </optgroup>
          ))}
        </select>
      </Field>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={t("name")}><input name="name" value={draft.name} onChange={(event) => updateField("name", event.target.value)} required maxLength={100} pattern="[a-z0-9][a-z0-9_.\-]*" className={inputClass} /></Field>
        <Field label={t("format")}><select name="type" className={inputClass} value={draft.type} onChange={(event) => updateField("type", event.target.value)}>
          <option value="Apt">APT</option><option value="Yum">YUM</option><option value="OpenSuSE">openSUSE</option>
        </select></Field>
      </div>
      <Field label={t("sourceUrl")}><input type="url" name="url" value={draft.url} onChange={(event) => updateField("url", event.target.value)} required maxLength={2048} placeholder="https://packages.example.invalid/" className={inputClass} /></Field>
      {draft.type === "Apt" && <div className="grid gap-3 sm:grid-cols-3">
        <Field label={t("distribution")}><input name="dist" value={draft.dist} onChange={(event) => updateField("dist", event.target.value)} required placeholder="stable" className={inputClass} /></Field>
        <Field label={t("component")}><input name="component" value={draft.component} onChange={(event) => updateField("component", event.target.value)} required className={inputClass} /></Field>
        <Field label={t("architecture")}><input name="arch" value={draft.arch} onChange={(event) => updateField("arch", event.target.value)} required className={inputClass} /></Field>
      </div>}
      <Field label={t("osvEcosystemOptional")}><input name="ecosystem" value={draft.ecosystem} onChange={(event) => updateField("ecosystem", event.target.value)} placeholder="Debian:13" className={inputClass} /></Field>
      <MirrorDownloadFields />
    </>
  );
}

export function PackageCheck({ repositories, initial }: {
  repositories: Repository[];
  initial: Record<string, string>;
}) {
  const t = useTranslations("security");
  const router = useRouter();
  const [name, setName] = useState(initial.repository || repositories[0]?.name || "");
  const repository = repositories.find((row) => row.name === name);
  return (
    <form className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5" onSubmit={(event) => {
      event.preventDefault();
      const form = new FormData(event.currentTarget);
      const query = new URLSearchParams();
      for (const [key, value] of form) if (typeof value === "string") query.set(key, value.trim());
      router.push(`/security?${query}`);
    }}>
      <Field label={t("fields.repository")}><select name="repository" value={name} onChange={(event) => setName(event.target.value)} className={inputClass}>
        {repositories.map((row) => <option key={row.name}>{row.name}</option>)}
      </select></Field>
      <Field label={t("fields.state")}><select key={name} name="tag" defaultValue={name === initial.repository ? initial.tag : "head"} className={inputClass}>
        <option value="head">{t("fields.headOption")}</option>
        {repository?.snapshots.map((tag) => <option key={tag}>{tag}</option>)}
      </select></Field>
      <Field label={t("fields.package")}><input name="package" required defaultValue={initial.package} placeholder="openssl" className={inputClass} /></Field>
      <Field label={t("fields.version")}><input name="version" required defaultValue={initial.version} className={inputClass} /></Field>
      <Field label={t("fields.architecture")}><input key={name} name="arch" required defaultValue={(name === initial.repository ? initial.arch : repository?.architecture?.split(",")[0]) || "amd64"} className={inputClass} /></Field>
      <button type="submit" className="w-fit rounded-md bg-brand px-3 py-2 text-sm font-medium text-white hover:bg-brand-strong">{t("checkPackageButton")}</button>
    </form>
  );
}
