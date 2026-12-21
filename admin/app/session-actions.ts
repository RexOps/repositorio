"use server";

import { revalidatePath } from "next/cache";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { getTranslations } from "next-intl/server";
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
  const t = await getTranslations("auth.errors");
  const username = form.get("username");
  const password = form.get("password");
  const redirectTo = form.get("redirectTo") === "/" ? "/" : undefined;
  if (typeof username !== "string" || typeof password !== "string" ||
      !username.trim() || username.length > 64 || !password || password.length > 256) {
    return { error: t("missingCredentials") };
  }

  try {
    const response = await requestAdmin("/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: username.trim(), password }),
    });
    if (response.status === 401) {
      return { error: t("invalidCredentials") };
    }

    if (response.status !== 201) throw new Error("Session could not be created");
    const { token, expiresIn } = await response.json();
    if (typeof token !== "string" || !sessionPattern.test(token) ||
        !Number.isSafeInteger(expiresIn) || expiresIn <= 0) {
      throw new Error("Invalid session response");
    }

    (await cookies()).set(sessionCookie, token, cookieOptions(expiresIn));
    revalidatePath("/", "layout");
  } catch {
    return { error: t("loginUnavailable") };
  }

  if (redirectTo) redirect(redirectTo);
  return {};
}

export async function logout(): Promise<FormState> {
  const t = await getTranslations("auth.errors");
  try {
    const token = await sessionToken();
    if (token) {
      const response = await requestAdmin("/session", { method: "DELETE" }, token);
      if (response.status !== 204) throw new Error("Session could not be closed");
    }

    (await cookies()).set(sessionCookie, "", cookieOptions(0));
    revalidatePath("/", "layout");
    return {};
  } catch {
    return { error: t("logoutUnavailable") };
  }
}
