import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Red",
  version: packageJson.version,
  copyright: `© ${currentYear}, Red.`,
  meta: {
    title: "Red — Autonomous Penetration Testing Console",
    description: "Console for the LLM-driven autonomous penetration testing system",
  },
};
