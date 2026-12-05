export type Repository = {
  name: string;
  format: string;
  kind: "mirror" | "local";
  ready: boolean;
  architecture: string | null;
  distribution: string | null;
  component: string | null;
  sourceHost: string | null;
  snapshots: string[];
};

const formats: Record<string, string> = {
  Apt: "APT",
  Yum: "YUM",
  OpenSuSE: "openSUSE",
  Plain: "Plain",
};

export function formatName(format: string) {
  return Object.hasOwn(formats, format) ? formats[format] : (format || "Unbekannt");
}
