import { BarChart3, ChevronRight, Container, Folder, KeyRound, Layers3, Network, Shield } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";
import { LogoutButton } from "./login-form";

const navigation = [
  { section: "", label: "Repositories", icon: Folder },
  { section: "mirror", label: "Mirror & Snapshots", icon: Layers3 },
  { section: "statistiken", label: "Statistiken", icon: BarChart3 },
  { section: "registry", label: "Container-Registry", icon: Container },
  { section: "sicherheit", label: "CVE / OSV", icon: Shield },
  { section: "infrastruktur", label: "Infrastruktur", icon: Network },
  { section: "tokens", label: "API-Tokens", icon: KeyRound },
];

export function AdminFrame({ section = "", username, demo, children }: {
  section?: string;
  username?: string;
  demo?: boolean;
  children: ReactNode;
}) {
  const label = navigation.find((item) => item.section === section)?.label ?? "Administration";
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[224px_minmax(0,1fr)]">
      <aside className="bg-forest px-4 py-5 text-white lg:sticky lg:top-0 lg:h-screen">
        <Link href="/" className="mb-6 flex w-fit items-center gap-3 rounded-sm px-1 lg:mb-8">
          <span className="grid size-10 place-items-center rounded-lg bg-brand">
            <Layers3 size={22} aria-hidden="true" />
          </span>
          <span>
            <span className="block text-lg leading-tight font-semibold tracking-tight">Repositorio</span>
            <span className="text-xs text-[#b8cdb8]">Administration</span>
          </span>
        </Link>
        <nav aria-label="Administration" className="flex flex-wrap gap-1 lg:flex-col">
          {navigation.map(({ section: item, label, icon: Icon }) => (
            <Link key={item} href={`/${item}`} aria-current={item === section ? "page" : undefined}
              className={`flex items-center gap-2.5 rounded-md px-2.5 py-2.5 text-sm ${item === section ? "bg-[#24432a] font-medium" : "text-[#b8cdb8] hover:bg-[#24432a] hover:text-white"}`}>
              <Icon size={17} aria-hidden="true" /> {label}
            </Link>
          ))}
        </nav>
      </aside>
      <div className="min-w-0">
        <header className="flex min-h-15 flex-wrap items-center justify-between gap-3 border-b border-line bg-white px-5 py-3 lg:px-8">
          <div className="flex items-center gap-2 text-sm text-muted">
            <span>Repositorio</span><ChevronRight size={14} aria-hidden="true" /><span className="font-medium text-ink">{label}</span>
          </div>
          {demo && <span className="rounded-full bg-mint px-3 py-1 text-xs font-medium text-brand-strong">Beispieldaten</span>}
          {username && (
            <div className="flex flex-wrap items-center gap-3">
              <span className="text-sm break-all text-muted">{username}</span>
              <LogoutButton />
            </div>
          )}
        </header>
        <main className="mx-auto max-w-[1600px] px-5 py-7 lg:px-8 lg:py-8">{children}</main>
      </div>
    </div>
  );
}
