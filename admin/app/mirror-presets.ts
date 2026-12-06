export type MirrorDraft = {
  name: string;
  type: string;
  url: string;
  dist: string;
  component: string;
  arch: string;
  ecosystem: string;
};

export const initialMirrorDraft: MirrorDraft = {
  name: "",
  type: "Apt",
  url: "",
  dist: "",
  component: "main",
  arch: "amd64",
  ecosystem: "",
};

export type PresetChannelKey = "main" | "updates" | "security";

type MirrorPreset = Pick<MirrorDraft, "name" | "url" | "ecosystem"> & {
  versionLabel: string;
  channelKey?: PresetChannelKey;
  channelText?: string;
} & (
  | { type: "Apt"; dist: string }
  | { type: "Yum" | "OpenSuSE" }
);

type MirrorPresetGroup = { label: string; presets: MirrorPreset[] };

function aptRelease(name: string, version: string, suite: string, ecosystem: string, archive: string, security: string): MirrorPreset[] {
  const release = { type: "Apt" as const, ecosystem };
  return [
    { ...release, name, versionLabel: version, channelKey: "main", url: archive, dist: suite },
    { ...release, name: `${name}-updates`, versionLabel: version, channelKey: "updates", url: archive, dist: `${suite}-updates` },
    { ...release, name: `${name}-security`, versionLabel: version, channelKey: "security", url: security, dist: `${suite}-security` },
  ];
}

function enterpriseRelease(name: string, version: string, ecosystem: string, archive: string): MirrorPreset[] {
  return ["BaseOS", "AppStream"].map((channel) => ({
    name: `${name}-${channel.toLowerCase()}`,
    versionLabel: version,
    channelText: channel,
    type: "Yum",
    url: `${archive}${channel}/x86_64/os/`,
    ecosystem,
  }));
}

const debianArchive = "https://deb.debian.org/debian/";
const debianSecurity = "https://security.debian.org/debian-security/";
const ubuntuArchive = "https://archive.ubuntu.com/ubuntu/";
const ubuntuSecurity = "https://security.ubuntu.com/ubuntu/";

export const mirrorPresetGroups: MirrorPresetGroup[] = [
  {
    label: "Debian · amd64",
    presets: aptRelease("debian-13", "Debian 13 Trixie", "trixie", "Debian:13", debianArchive, debianSecurity),
  },
  {
    label: "Ubuntu · amd64",
    presets: [
      ...aptRelease("ubuntu-26.04", "Ubuntu 26.04 LTS Resolute", "resolute", "Ubuntu:26.04:LTS", ubuntuArchive, ubuntuSecurity),
      ...aptRelease("ubuntu-24.04", "Ubuntu 24.04 LTS Noble", "noble", "Ubuntu:24.04:LTS", ubuntuArchive, ubuntuSecurity),
      ...aptRelease("ubuntu-22.04", "Ubuntu 22.04 LTS Jammy", "jammy", "Ubuntu:22.04:LTS", ubuntuArchive, ubuntuSecurity),
    ],
  },
  {
    label: "Rocky Linux · x86_64",
    presets: [
      ...enterpriseRelease("rocky-10", "Rocky Linux 10", "Rocky Linux:10", "https://download.rockylinux.org/pub/rocky/10/"),
      ...enterpriseRelease("rocky-9", "Rocky Linux 9", "Rocky Linux:9", "https://download.rockylinux.org/pub/rocky/9/"),
    ],
  },
  {
    label: "AlmaLinux · x86_64",
    presets: [
      ...enterpriseRelease("almalinux-10", "AlmaLinux 10", "AlmaLinux:10", "https://repo.almalinux.org/almalinux/10/"),
      ...enterpriseRelease("almalinux-9", "AlmaLinux 9", "AlmaLinux:9", "https://repo.almalinux.org/almalinux/9/"),
    ],
  },
  {
    label: "Fedora · x86_64",
    presets: [
      { name: "fedora-45", versionLabel: "Fedora 45", channelText: "Everything", type: "Yum", url: "https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Everything/x86_64/os/", ecosystem: "" },
      { name: "fedora-45-updates", versionLabel: "Fedora 45", channelKey: "updates", type: "Yum", url: "https://dl.fedoraproject.org/pub/fedora/linux/updates/45/Everything/x86_64/", ecosystem: "" },
    ],
  },
  {
    label: "openSUSE",
    presets: [
      { name: "opensuse-leap-16.1-oss", versionLabel: "openSUSE Leap 16.1", channelText: "OSS (x86_64)", type: "OpenSuSE", url: "https://download.opensuse.org/distribution/leap/16.1/repo/oss/x86_64/", ecosystem: "openSUSE:Leap 16.1" },
      { name: "opensuse-tumbleweed-oss", versionLabel: "openSUSE Tumbleweed", channelText: "OSS", type: "OpenSuSE", url: "https://download.opensuse.org/tumbleweed/repo/oss/", ecosystem: "openSUSE:Tumbleweed" },
    ],
  },
];

export const mirrorPresets = mirrorPresetGroups.flatMap(({ presets }) => presets);
