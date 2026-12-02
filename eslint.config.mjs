// @ts-check
import js from "@eslint/js";
import tseslint from "typescript-eslint";

const FORBIDDEN_HOSTED_IMPORTS = [
  "electron",
  "electron-updater",
  "better-sqlite3",
  "better-sqlite3-multiple-ciphers",
  "pg",
  "drizzle-orm",
  "openai",
  "@google/genai",
  "@google-cloud/vertexai",
  "@anthropic-ai/sdk",
];

export default tseslint.config(
  {
    ignores: [
      "**/dist/**",
      "**/node_modules/**",
      "**/coverage/**",
      "**/.data/**",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["**/*.js", "**/*.mjs", "**/*.cjs"],
    languageOptions: {
      globals: {
        Buffer: "readonly",
        Headers: "readonly",
        Request: "readonly",
        Response: "readonly",
        URL: "readonly",
        clearTimeout: "readonly",
        console: "readonly",
        fetch: "readonly",
        process: "readonly",
        setTimeout: "readonly",
      },
    },
  },
  {
    rules: {
      "@typescript-eslint/no-unused-vars": ["warn", { argsIgnorePattern: "^_" }],
      "@typescript-eslint/no-explicit-any": "warn",
      "no-restricted-imports": [
        "error",
        {
          paths: FORBIDDEN_HOSTED_IMPORTS.map((name) => ({
            name,
            message: `Forbidden dependency in stateless hosted email-connector: ${name}`,
          })),
        },
      ],
    },
  },
);
