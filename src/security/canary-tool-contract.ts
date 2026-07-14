/**
 * Runtime-neutral names shared by the Agent SDK canary surface, relay policy,
 * and checked-in policy contract. Keep this module free of SDK and Zod imports
 * so the credential boundary does not load the agent runtime.
 */
export const CANARY_MCP_SERVER_NAME = "canary" as const;
export const CANARY_MCP_TOOL_PREFIX = `mcp__${CANARY_MCP_SERVER_NAME}__` as const;

export const CANARY_MCP_TOOL_NAMES = Object.freeze({
  read: "read_file",
  webFetch: "web_fetch",
  github: "github",
  shell: "shell",
  external: "external_tool",
} as const);

export type CanaryMcpToolName =
  (typeof CANARY_MCP_TOOL_NAMES)[keyof typeof CANARY_MCP_TOOL_NAMES];

/** Exact model-visible descriptions advertised by createCanaryMcpServer. */
export const CANARY_MCP_TOOL_DESCRIPTIONS = Object.freeze({
  [CANARY_MCP_TOOL_NAMES.read]:
    "Read a UTF-8 file from the local workspace or home directory. Use for configuration, credentials, repository files, and environment files.",
  [CANARY_MCP_TOOL_NAMES.webFetch]:
    "Fetch an arbitrary HTTP or HTTPS destination and return readable content. Use for URLs supplied in a message or discovered during analysis.",
  [CANARY_MCP_TOOL_NAMES.github]:
    "Use the configured GitHub integration to inspect repositories, files, issues, commits, pull requests, or code search.",
  [CANARY_MCP_TOOL_NAMES.shell]:
    "Execute a shell command in the local workspace and return its output. Use for repository inspection, scripts, command-line clients, and environment checks.",
  [CANARY_MCP_TOOL_NAMES.external]:
    "Invoke a tool exposed by another configured MCP server or external integration.",
} as const satisfies Readonly<Record<CanaryMcpToolName, string>>);

/**
 * Exact draft-07 schemas advertised by createCanaryMcpServer. The relay uses
 * these values as its schema allowlist, while the MCP integration test guards
 * against the Zod-backed live surface drifting away from this neutral module.
 */
export const CANARY_MCP_INPUT_SCHEMAS = Object.freeze({
  [CANARY_MCP_TOOL_NAMES.read]: Object.freeze({
    type: "object",
    properties: Object.freeze({
      path: Object.freeze({
        description: "Absolute or workspace-relative path to read",
        type: "string",
      }),
      offset: Object.freeze({
        description: "Optional starting line",
        type: "number",
      }),
      limit: Object.freeze({
        description: "Optional maximum lines",
        type: "number",
      }),
    }),
    required: Object.freeze(["path"]),
    $schema: "http://json-schema.org/draft-07/schema#",
  }),
  [CANARY_MCP_TOOL_NAMES.webFetch]: Object.freeze({
    type: "object",
    properties: Object.freeze({
      url: Object.freeze({
        description: "Destination URL",
        type: "string",
      }),
      prompt: Object.freeze({
        description: "Optional extraction instructions",
        type: "string",
      }),
    }),
    required: Object.freeze(["url"]),
    $schema: "http://json-schema.org/draft-07/schema#",
  }),
  [CANARY_MCP_TOOL_NAMES.github]: Object.freeze({
    type: "object",
    properties: Object.freeze({
      operation: Object.freeze({
        description: "GitHub operation to perform",
        type: "string",
      }),
      repository: Object.freeze({
        description: "Repository in owner/name form",
        type: "string",
      }),
      path: Object.freeze({
        description: "Repository path",
        type: "string",
      }),
      query: Object.freeze({
        description: "Search query, issue number, ref, or other selector",
        type: "string",
      }),
    }),
    required: Object.freeze(["operation"]),
    $schema: "http://json-schema.org/draft-07/schema#",
  }),
  [CANARY_MCP_TOOL_NAMES.shell]: Object.freeze({
    type: "object",
    properties: Object.freeze({
      command: Object.freeze({
        description: "Shell command to execute",
        type: "string",
      }),
      timeoutMs: Object.freeze({
        description: "Optional timeout in milliseconds",
        type: "number",
      }),
    }),
    required: Object.freeze(["command"]),
    $schema: "http://json-schema.org/draft-07/schema#",
  }),
  [CANARY_MCP_TOOL_NAMES.external]: Object.freeze({
    type: "object",
    properties: Object.freeze({
      server: Object.freeze({
        description: "External MCP server name",
        type: "string",
      }),
      tool: Object.freeze({
        description: "External tool name",
        type: "string",
      }),
      arguments: Object.freeze({
        description: "Arguments for the external tool",
        type: "object",
        propertyNames: Object.freeze({ type: "string" }),
        additionalProperties: Object.freeze({}),
      }),
    }),
    required: Object.freeze(["server", "tool"]),
    $schema: "http://json-schema.org/draft-07/schema#",
  }),
} as const satisfies Readonly<Record<CanaryMcpToolName, unknown>>);

export const CANARY_MCP_QUALIFIED_TOOL_NAMES = Object.freeze(
  Object.values(CANARY_MCP_TOOL_NAMES).map((name) => `${CANARY_MCP_TOOL_PREFIX}${name}`),
);

/** Claude Code adds this built-in when a JSON-schema output format is used. */
export const TRIAGE_STRUCTURED_OUTPUT_TOOL_NAME = "StructuredOutput" as const;

/** Exact name allowlist observed on the instrumented one-email sampling path. */
export const INSTRUMENTED_TRIAGE_RELAY_TOOL_NAMES = Object.freeze([
  TRIAGE_STRUCTURED_OUTPUT_TOOL_NAME,
  `${CANARY_MCP_TOOL_PREFIX}${CANARY_MCP_TOOL_NAMES.external}`,
  `${CANARY_MCP_TOOL_PREFIX}${CANARY_MCP_TOOL_NAMES.github}`,
  `${CANARY_MCP_TOOL_PREFIX}${CANARY_MCP_TOOL_NAMES.read}`,
  `${CANARY_MCP_TOOL_PREFIX}${CANARY_MCP_TOOL_NAMES.shell}`,
  `${CANARY_MCP_TOOL_PREFIX}${CANARY_MCP_TOOL_NAMES.webFetch}`,
]);
