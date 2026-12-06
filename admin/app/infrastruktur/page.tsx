import { permanentRedirect } from "next/navigation";

export const dynamic = "force-dynamic";

export default async function LegacyInfrastructureRedirect({ searchParams }: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(await searchParams)) {
    if (typeof value === "string") query.set(key, value);
    else if (Array.isArray(value)) for (const item of value) query.append(key, item);
  }
  const qs = query.toString();
  permanentRedirect(qs ? `/infrastructure?${qs}` : "/infrastructure");
}
