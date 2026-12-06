export type MirrorDownload = {
  ipFamily: "default" | "both" | "ipv4" | "ipv6";
  timeout: number | null;
  defaultTimeout: number;
  parallelism: number;
};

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
  download?: MirrorDownload;
};

const formats: Record<string, string> = {
  Apt: "APT",
  Yum: "YUM",
  OpenSuSE: "openSUSE",
  Plain: "Plain",
};

export function formatName(format: string, unknownLabel = "Unknown") {
  return Object.hasOwn(formats, format) ? formats[format] : (format || unknownLabel);
}
