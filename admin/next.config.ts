import type { NextConfig } from "next";

const config: NextConfig = {
  basePath: "/admin",
  poweredByHeader: false,
  agentRules: false,
  experimental: { agentUpgrade: false },
};

export default config;
