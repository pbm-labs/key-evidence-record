import { defineConfig } from "cf/config";

export default defineConfig({
  accountId: "9deab2b981096c5b012feb4a52546fe6",
  worker: {
    name: "ker",
    compatibilityDate: "2026-12-24",
    domains: ["ker.pbm-labs.com"],
    workersDev: false,
    observability: {
      enabled: true,
      traces: {
        enabled: true,
      },
    },
  },
});
