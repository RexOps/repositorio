import "server-only";

import { cookies } from "next/headers";

export const sessionCookie = "repositorio_session";
export const sessionPattern = /^[a-f0-9]{64}$/;

export function adminOrigin() {
  const url = URL.parse(process.env.REPOSITORIO_API_URL ?? "");
  if (!url || !["http:", "https:"].includes(url.protocol) || url.username || url.password) return null;
  return url.origin;
}

export async function sessionToken() {
  const token = (await cookies()).get(sessionCookie)?.value;
  return token && sessionPattern.test(token) ? token : undefined;
}

export type AdminEndpoint =
  | "/repositories"
  | "/session"
  | "/tokens"
  | `/tokens/${string}`
  | "/users"
  | "/users/anonymous"
  | `/users/${string}`
  | "/mirrors"
  | "/mirrors/download"
  | "/operations"
  | `/operations/${string}`
  | "/registry"
  | "/registry/tag"
  | "/security"
  | "/security/source"
  | "/security/catalog"
  | "/infrastructure"
  | `/infrastructure/${string}`;

export function requestAdmin(path: AdminEndpoint, init?: RequestInit, token?: string, query?: URLSearchParams) {
  const origin = adminOrigin();
  if (!origin) throw new Error("Repositorio API origin is unavailable");

  const headers = new Headers(init?.headers);
  headers.set("Accept", "application/json");
  if (token) headers.set("Authorization", `Bearer ${token}`);

  const url = new URL(`/_repositorio/admin${path}`, origin);
  if (query) url.search = query.toString();
  return fetch(url, {
    ...init,
    headers,
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
}
