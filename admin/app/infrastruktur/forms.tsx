"use client";

import { useState } from "react";
import { ArrowRight, Upload, X } from "lucide-react";
import { deleteLink, rescan, saveLink, saveNode, uploadSbom } from "./actions";
import {
  type Impact, type InfraLink, type InfraNode, type NodeKind, type Relationship,
  impactLabels, isRuntimeNode, nodeLabels, relationshipLabels,
} from "./model";
import { ActionForm, button, field, Labeled, nodePath, panel, primary } from "./ui";

export function NodeForm({ kind, nodes, node, defaultParent }: {
  kind: NodeKind; nodes: InfraNode[]; node?: InfraNode; defaultParent?: string;
}) {
  const parents = nodes.filter(item => item.kind === (kind === "service" ? "system" : "group"));
  const parentRequired = kind === "system" || kind === "project";
  return <section className={`${panel} p-4`}>
    <h3 className="mb-3 font-semibold">{node ? `${nodeLabels[kind]} bearbeiten` : `${nodeLabels[kind]} anlegen`}</h3>
    <ActionForm action={saveNode} className="grid gap-3">
      {pending => <>
        {node && <input type="hidden" name="id" value={node.id} />}
        <input type="hidden" name="kind" value={kind} />
        <Labeled name="Name"><input className={field} name="name" required maxLength={120} defaultValue={node?.name} /></Labeled>
        {kind !== "group" && <Labeled name={kind === "service" ? "System (optional)" : "Gruppe"}>
          <select className={field} name="parentId" defaultValue={node?.parentId ?? defaultParent ?? ""} required={parentRequired}>
            <option value="" disabled={parentRequired}>{kind === "service" ? "Kein System (nicht zugeordnet)" : "Bitte wählen"}</option>
            {parents.map(parent => <option key={parent.id} value={parent.id}>{parent.name}</option>)}
          </select>
        </Labeled>}
        {kind === "system" && <Labeled name="Umgebung">
          <input className={field} name="environment" required maxLength={60} defaultValue={node?.environment ?? "Produktion"} />
        </Labeled>}
        <button className={primary} disabled={pending || (parentRequired && !parents.length)}>
          {pending ? "Speichert …" : node ? "Änderungen speichern" : "Anlegen"}
        </button>
      </>}
    </ActionForm>
  </section>;
}

export function LinkForm({ nodes, sourceId, targetId, link, onClose }: {
  nodes: InfraNode[]; sourceId?: string; targetId?: string; link?: InfraLink; onClose: () => void;
}) {
  const options = nodes.filter(isRuntimeNode);
  const byId = new Map(nodes.map(node => [node.id, node]));
  const [source, setSource] = useState(sourceId ?? link?.sourceId ?? "");
  const [target, setTarget] = useState(targetId ?? link?.targetId ?? "");
  const [relationship, setRelationship] = useState<Relationship>(link?.relationship ?? "forwards_to");
  const [impact, setImpact] = useState<Impact>(link?.impact ?? "unknown");
  const sourceNode = byId.get(source);
  const targetNode = byId.get(target);
  return <section className={`${panel} p-4`}>
    <div className="mb-4 flex justify-between gap-2">
      <h3 className="font-semibold">{link ? "Verbindung bearbeiten" : "Verbindung hinzufügen"}</h3>
      <button type="button" className="text-muted hover:text-ink" onClick={onClose} aria-label="Formular schließen"><X size={19} /></button>
    </div>
    <ActionForm action={async (state, fields) => {
      const result = await saveLink(state, fields);
      if (!result.error) onClose();
      return result;
    }} className="grid gap-3">
      {pending => <>
        {link && <input type="hidden" name="id" value={link.id} />}
        <Labeled name="Quelle"><select className={field} name="sourceId" value={source}
          onChange={event => setSource(event.target.value)} required>
          <option value="">System oder Dienst wählen</option>
          {options.map(node => <option key={node.id} value={node.id} disabled={node.id === target}>{nodePath(node, byId)}</option>)}
        </select></Labeled>
        <Labeled name="Beziehung"><select className={field} name="relationship" value={relationship} onChange={event => setRelationship(event.target.value as Relationship)}>
          {Object.entries(relationshipLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select></Labeled>
        <Labeled name="Ziel"><select className={field} name="targetId" value={target}
          onChange={event => setTarget(event.target.value)} required>
          <option value="">System oder Dienst wählen</option>
          {options.map(node => <option key={node.id} value={node.id} disabled={node.id === source}>{nodePath(node, byId)}</option>)}
        </select></Labeled>
        {sourceNode && targetNode && <div className="flex flex-wrap items-center gap-2 rounded-md bg-mint p-3 text-sm">
          <span className="font-mono">{sourceNode.name}</span><ArrowRight size={16} aria-hidden="true" />
          <span className="font-mono">{targetNode.name}</span>
        </div>}
        <Labeled name={relationship === "depends_on" ? "Auswirkung bei Zielausfall" : "Auswirkung auf den Aufrufpfad"}>
          <select className={field} name="impact" value={impact} onChange={event => setImpact(event.target.value as Impact)}>
            {Object.entries(impactLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </Labeled>
        <div className="flex flex-wrap gap-2">
          <button className={primary} disabled={pending || !source || !target || source === target}>{pending ? "Speichert …" : "Verbindung speichern"}</button>
          <button type="button" className={button} onClick={onClose}>Schließen</button>
        </div>
      </>}
    </ActionForm>
  </section>;
}

export function RemoveLink({ id, onRemoved }: { id: string; onRemoved: () => void }) {
  return <ActionForm action={async (state, fields) => {
    const result = await deleteLink(state, fields);
    if (!result.error) onRemoved();
    return result;
  }}>
    {pending => <>
      <input type="hidden" name="id" value={id} />
      <button className="text-sm text-red-800 hover:underline" disabled={pending}>Entfernen</button>
    </>}
  </ActionForm>;
}

export function RescanForm({ id, label = "Erneut scannen" }: { id: string; label?: string }) {
  return <ActionForm action={rescan}>
    {pending => <>
      <input type="hidden" name="id" value={id} />
      <button className={button} disabled={pending}>{pending ? "Startet …" : label}</button>
    </>}
  </ActionForm>;
}

type UploadKind = Exclude<NodeKind, "group">;
const unassignedScope = "__unassigned__";

export function UploadForm({ nodes, defaultTarget }: { nodes: InfraNode[]; defaultTarget?: string }) {
  const byId = new Map(nodes.map(node => [node.id, node]));
  const initial = defaultTarget ? byId.get(defaultTarget) : undefined;
  const initialUnassigned = initial?.kind === "service" && !initial.parentId;
  const initialSystem = initial?.kind === "service" ? byId.get(initial.parentId ?? "") : initial?.kind === "system" ? initial : undefined;
  const groups = nodes.filter(node => node.kind === "group");
  const [kind, setKind] = useState<UploadKind>(initial && initial.kind !== "group" ? initial.kind : "system");
  const [group, setGroup] = useState(
    initialUnassigned ? unassignedScope : initial?.kind === "group" ? initial.id : initialSystem?.parentId ?? initial?.parentId ?? "",
  );
  const [system, setSystem] = useState(initialSystem?.id ?? "");
  const [service, setService] = useState(initial?.kind === "service" ? initial.id : "");
  const [project, setProject] = useState(initial?.kind === "project" ? initial.id : "");
  const [file, setFile] = useState<File>();
  const [input, setInput] = useState<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const target = { system, service, project }[kind];
  const unassignedServiceScope = kind === "service" && group === unassignedScope;
  const tooLarge = Boolean(file && file.size > 10 * 1024 * 1024);
  return <>
    <p className="text-sm text-muted">Importiere SBOMs für Systeme mit beliebigen Paketquellen, für Dienste und für selbst entwickelte Software.</p>
    <ActionForm action={uploadSbom} onReset={() => setFile(undefined)} className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(260px,1fr)]">
      {pending => <>
        <div className="grid gap-4">
          <section className={`${panel} p-5`}>
            <h2 className="mb-3 font-semibold">Datei wählen</h2>
            <label className={`grid cursor-pointer justify-items-center gap-2 rounded-lg border border-dashed p-6 text-center ${dragging ? "border-brand bg-mint" : "border-line bg-canvas"}`}
              onDragOver={event => { event.preventDefault(); setDragging(true); }}
              onDragLeave={() => setDragging(false)}
              onDrop={event => {
                event.preventDefault();
                setDragging(false);
                const dropped = event.dataTransfer.files[0];
                if (!dropped || !input) return;
                const transfer = new DataTransfer();
                transfer.items.add(dropped);
                input.files = transfer.files;
                setFile(dropped);
              }}>
              <Upload size={23} className="text-brand-strong" aria-hidden="true" />
              <span className="font-medium">SBOM hierher ziehen oder Datei auswählen</span>
              <span className="text-sm text-muted">CycloneDX-JSON oder SPDX 2.x (.spdx, .spdx.json), bis 10 MiB</span>
              <input ref={setInput} name="sbom" type="file" accept=".json,.cdx,.spdx" className="max-w-full text-sm file:mr-2 file:rounded file:border-0 file:bg-mint file:px-3 file:py-2"
                onChange={event => setFile(event.target.files?.[0])} required />
            </label>
            {tooLarge && <p role="alert" className="mt-2 text-sm text-red-800">Die Datei überschreitet 10 MiB.</p>}
          </section>
          <section className={`${panel} p-5`}>
            <h2 className="mb-3 font-semibold">Zuordnen</h2>
            <div className="grid gap-3 sm:grid-cols-2">
              <Labeled name="Zieltyp">
                <select className={field} value={kind} onChange={event => {
                  const next = event.target.value as UploadKind;
                  setKind(next);
                  if (next !== "service" && group === unassignedScope) setGroup("");
                }}>
                  <option value="system">System</option><option value="service">Dienst</option><option value="project">Softwareprojekt</option>
                </select>
              </Labeled>
              <Labeled name="Gruppe">
                <select className={field} value={group} required onChange={event => { setGroup(event.target.value); setSystem(""); setService(""); setProject(""); }}>
                  <option value="">Gruppe wählen</option>
                  {kind === "service" && <option value={unassignedScope}>Nicht zugeordnet (kein System)</option>}
                  {groups.map(node => <option key={node.id} value={node.id}>{node.name}</option>)}
                </select>
              </Labeled>
              {kind !== "project" && !unassignedServiceScope && <Labeled name="System">
                <select className={field} value={system} required onChange={event => { setSystem(event.target.value); setService(""); }}>
                  <option value="">System wählen</option>
                  {nodes.filter(node => node.kind === "system" && node.parentId === group).map(node => <option key={node.id} value={node.id}>{node.name}</option>)}
                </select>
              </Labeled>}
              {kind === "project" && <Labeled name="Softwareprojekt">
                <select className={field} value={project} required onChange={event => setProject(event.target.value)}>
                  <option value="">Projekt wählen</option>
                  {nodes.filter(node => node.kind === "project" && node.parentId === group).map(node => <option key={node.id} value={node.id}>{node.name}</option>)}
                </select>
              </Labeled>}
              {kind === "service" && <Labeled name="Dienst">
                <select className={field} value={service} required onChange={event => setService(event.target.value)}>
                  <option value="">Dienst wählen</option>
                  {nodes.filter(node => node.kind === "service" && (unassignedServiceScope ? !node.parentId : node.parentId === system))
                    .map(node => <option key={node.id} value={node.id}>{node.name}</option>)}
                </select>
              </Labeled>}
            </div>
          </section>
        </div>
        <section className={`${panel} self-start p-5`}>
          <h2 className="mb-3 font-semibold">Importvorschau</h2>
          <dl className="mb-4 grid grid-cols-[auto_1fr] gap-x-3 gap-y-2 text-sm">
            <dt className="text-muted">Datei</dt><dd className="break-all font-mono">{file?.name ?? "—"}</dd>
            <dt className="text-muted">Größe</dt><dd>{file ? `${(file.size / 1024).toFixed(1)} KiB` : "—"}</dd>
            <dt className="text-muted">Ziel</dt><dd className="break-all font-mono">{byId.get(target)?.name ?? "—"}</dd>
          </dl>
          <input name="target" type="hidden" value={target} />
          <button className={primary} disabled={pending || !file || !target || tooLarge}>{pending ? "Importiert …" : "Importieren und scannen"}</button>
        </section>
      </>}
    </ActionForm>
    <details className={`${panel} p-4`}>
      <summary className="cursor-pointer font-medium">{nodeLabels[kind]} als Importziel anlegen</summary>
      <div className="mt-3 grid items-start gap-3 md:grid-cols-2">
        {!groups.length && kind !== "service" && <NodeForm kind="group" nodes={nodes} />}
        {kind === "service" && !unassignedServiceScope && !nodes.some(node => node.kind === "system" && (!group || node.parentId === group)) && <NodeForm kind="system" nodes={nodes} defaultParent={group} key={group} />}
        <NodeForm kind={kind} nodes={nodes} defaultParent={kind === "service" ? (unassignedServiceScope ? undefined : system) : group} key={`${kind}:${group}:${system}`} />
      </div>
    </details>
    <details className={`${panel} p-4`}>
      <summary className="cursor-pointer font-medium">SBOM mit Trivy erzeugen</summary>
      {[
        ["Aus einem Projektverzeichnis", "trivy fs --format cyclonedx --output projekt.cdx.json ."],
        ["Mit Entwicklungsabhängigkeiten (npm, Yarn, Gradle)", "trivy fs --include-dev-deps --format cyclonedx --output projekt-dev.cdx.json ."],
        ["Aus einem Container-Image", "trivy image --format cyclonedx --output image.cdx.json checkout-api:1.8.4"],
        ["Aus dem Dateisystem eines Hosts", "trivy rootfs --format cyclonedx --output system.cdx.json /"],
      ].map(([label, command]) => <div key={label} className="mt-3">
        <p className="text-sm text-muted">{label}</p>
        <pre className="mt-1 overflow-x-auto rounded bg-canvas p-3 text-xs">{command}</pre>
      </div>)}
    </details>
  </>;
}
