"use server";

import { cookies } from "next/headers";
import { requestAdmin, sessionCookie, sessionPattern, sessionToken } from "./admin-api";

type FormState = { error?: string };

function cookieOptions(maxAge: number) {
  return {
    path: "/admin",
    httpOnly: true,
    secure: process.env.REPOSITORIO_COOKIE_SECURE !== "false",
    sameSite: "lax" as const,
    maxAge,
  };
}

export async function login(_previous: FormState, form: FormData): Promise<FormState> {
  const username = form.get("username");
  const password = form.get("password");
  if (typeof username !== "string" || typeof password !== "string" ||
      !username.trim() || username.length > 64 || !password || password.length > 256) {
    return { error: "Bitte gib Benutzernamen und Passwort ein." };
  }

  try {
    const response = await requestAdmin("/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: username.trim(), password }),
    });
    if (response.status === 401) {
      return { error: "Anmeldung fehlgeschlagen. Prüfe deine Zugangsdaten oder versuche es später erneut." };
    }

    if (response.status !== 201) throw new Error("Session could not be created");
    const { token, expiresIn } = await response.json();
    if (typeof token !== "string" || !sessionPattern.test(token) ||
        !Number.isSafeInteger(expiresIn) || expiresIn <= 0) {
      throw new Error("Invalid session response");
    }

    (await cookies()).set(sessionCookie, token, cookieOptions(expiresIn));
    return {};
  } catch {
    return { error: "Die Anmeldung ist gerade nicht verfügbar." };
  }
}

export async function logout(): Promise<FormState> {
  try {
    const token = await sessionToken();
    if (token) {
      const response = await requestAdmin("/session", { method: "DELETE" }, token);
      if (response.status !== 204) throw new Error("Session could not be closed");
    }

    (await cookies()).set(sessionCookie, "", cookieOptions(0));
    return {};
  } catch {
    return { error: "Die Abmeldung ist gerade nicht verfügbar. Bitte versuche es erneut." };
  }
}
