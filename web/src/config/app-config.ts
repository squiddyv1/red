import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "ARTEX Red",
  version: packageJson.version,
  copyright: `© ${currentYear}, ARTEX Red.`,
  meta: {
    title: "ARTEX Red — Autonomous Penetration Testing Console",
    description: "Console for the LLM-driven autonomous penetration testing system",
  },
};
