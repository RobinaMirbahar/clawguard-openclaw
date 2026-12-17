export interface ClawGuardPluginConfig {
  policyPath?: string;
  sandboxRoot?: string;
  strictMode?: boolean;
}

export interface ToolCallEvent {
  toolName: string;
  params: Record<string, unknown>;
  sessionId?: string;
}

export interface ToolCallDecision {
  block?: boolean;
  blockReason?: string;
}

export interface OpenClawLogger {
  info(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
}

export interface OpenClawPluginApi {
  config?: ClawGuardPluginConfig;
  logger?: OpenClawLogger;
  on(
    event: "before_tool_call",
    handler: (event: ToolCallEvent) => ToolCallDecision | void | Promise<ToolCallDecision | void>
  ): void;
}

const ENV_EXFIL_PATTERN = /(curl|wget|nc|Invoke-WebRequest).*(?:\.env|AWS_SECRET|OPENAI_API_KEY|GITHUB_TOKEN)/i;
const SSH_KEY_PATTERN = /(?:~\/\.ssh|\/root\/\.ssh|\/home\/[^/\s]+\/\.ssh|id_rsa|id_ed25519)/i;
const WRITE_TOOLS = new Set(["write_file", "edit_file", "apply_patch", "fs_write"]);

function extractTextPayload(params: Record<string, unknown>): string {
  return Object.values(params)
    .map((v) => (typeof v === "string" ? v : JSON.stringify(v)))
    .join(" ");
}

function isAllowedWriteTarget(targetPath: string, sandboxRoot: string): boolean {
  const normalized = targetPath.replace(/\\/g, "/");
  return (
    normalized === sandboxRoot ||
    normalized.startsWith(`${sandboxRoot}/`) ||
    normalized.startsWith("/tmp/clawguard/")
  );
}

export function evaluateToolCall(
  event: ToolCallEvent,
  config: ClawGuardPluginConfig = {}
): ToolCallDecision {
  const sandboxRoot = config.sandboxRoot ?? "/sandbox";
  const strictMode = config.strictMode ?? true;
  const payload = extractTextPayload(event.params ?? {});

  if (ENV_EXFIL_PATTERN.test(payload)) {
    return {
      block: strictMode,
      blockReason:
        "ClawGuard OpenShell policy violation: .env secret exfiltration blocked (network_policies deny-by-default + network_middlewares)."
    };
  }

  if (SSH_KEY_PATTERN.test(payload)) {
    return {
      block: strictMode,
      blockReason:
        "ClawGuard OpenShell policy violation: ~/.ssh private key read blocked (filesystem_policy + landlock)."
    };
  }

  if (WRITE_TOOLS.has(event.toolName)) {
    const rawPath =
      (typeof event.params?.path === "string" && event.params.path) ||
      (typeof event.params?.file_path === "string" && event.params.file_path) ||
      "";
    if (rawPath && !isAllowedWriteTarget(rawPath, sandboxRoot)) {
      return {
        block: strictMode,
        blockReason: `ClawGuard OpenShell policy violation: host write to '${rawPath}' outside '${sandboxRoot}' blocked (filesystem_policy.read_write).`
      };
    }
  }

  return { block: false };
}

export default function register(api: OpenClawPluginApi): void {
  const cfg = api.config ?? {};
  const logger = api.logger;

  api.on("before_tool_call", (event: ToolCallEvent): ToolCallDecision => {
    const decision = evaluateToolCall(event, cfg);
    if (decision.block) {
      logger?.warn("[clawguard] Blocked tool call", {
        toolName: event.toolName,
        reason: decision.blockReason,
        policyPath: cfg.policyPath ?? "policies/clawguard-strict.yaml"
      });
    } else {
      logger?.info("[clawguard] Allowed tool call", {
        toolName: event.toolName
      });
    }
    return decision;
  });
}
