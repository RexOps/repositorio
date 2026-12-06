import { BarChart3, ChevronRight, Container, Folder, KeyRound, Layers3, Network, Shield } from "lucide-react";
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import type { ReactNode } from "react";
import { LanguageSwitcher } from "./language-switcher";
import { LogoutButton } from "./login-form";

const navigation = [
  { section: "", key: "repositories", icon: Folder },
  { section: "mirror", key: "mirror", icon: Layers3 },
  { section: "statistics", key: "statistics", icon: BarChart3 },
  { section: "registry", key: "registry", icon: Container },
  { section: "security", key: "security", icon: Shield },
  { section: "infrastructure", key: "infrastructure", icon: Network },
  { section: "tokens", key: "tokens", icon: KeyRound },
] as const;

export async function AdminFrame({ section = "", username, demo, children }: {
  section?: string;
  username?: string;
  demo?: boolean;
  children: ReactNode;
}) {
  const tNav = await getTranslations("nav");
  const tCommon = await getTranslations("common");
  const activeNav = navigation.find((item) => item.section === section);
  const label = activeNav ? tNav(activeNav.key) : tNav("defaultSection");

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[224px_minmax(0,1fr)]">
      <aside className="bg-forest px-4 py-5 text-white lg:sticky lg:top-0 lg:h-screen">
        <Link href="/" className="mb-6 flex w-fit items-center gap-3 rounded-sm px-1 lg:mb-8">
          <span className="grid size-10 place-items-center rounded-lg bg-brand">
            <Layers3 size={22} aria-hidden="true" />
          </span>
          <span>
            <span className="block text-lg leading-tight font-semibold tracking-tight">{tNav("brand")}</span>
            <span className="text-xs text-[#b8cdb8]">{tNav("subtitle")}</span>
          </span>
        </Link>
        <nav aria-label={tNav("ariaLabel")} className="flex flex-wrap gap-1 lg:flex-col">
          {navigation.map(({ section: item, key, icon: Icon }) => (
            <Link key={item} href={`/${item}`} aria-current={item === section ? "page" : undefined}
              className={`flex items-center gap-2.5 rounded-md px-2.5 py-2.5 text-sm ${item === section ? "bg-[#24432a] font-medium" : "text-[#b8cdb8] hover:bg-[#24432a] hover:text-white"}`}>
              <Icon size={17} aria-hidden="true" /> {tNav(key)}
            </Link>
          ))}
        </nav>
      </aside>
      <div className="min-w-0">
        <header className="flex min-h-15 flex-wrap items-center justify-between gap-3 border-b border-line bg-white px-5 py-3 lg:px-8">
          <div className="flex items-center gap-2 text-sm text-muted">
            <span>{tNav("brand")}</span><ChevronRight size={14} aria-hidden="true" /><span className="font-medium text-ink">{label}</span>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <LanguageSwitcher variant="light" />
            {demo && <span className="rounded-full bg-mint px-3 py-1 text-xs font-medium text-brand-strong">{tCommon("demoData")}</span>}
            {username && (
              <>
                <span className="text-sm break-all text-muted">{username}</span>
                <LogoutButton />
              </>
            )}
          </div>
        </header>
        <main className="mx-auto max-w-[1600px] px-5 py-7 lg:px-8 lg:py-8">{children}</main>
      </div>
    </div>
  );
}
