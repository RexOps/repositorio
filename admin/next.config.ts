import type { NextConfig } from "next";

const config: NextConfig = {
  basePath: "/admin",
  poweredByHeader: false,
  agentRules: false,
  experimental: { agentUpgrade: false, serverActions: { bodySizeLimit: "12mb" } },
};

export default config;
