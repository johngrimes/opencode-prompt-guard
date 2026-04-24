import { scan } from "./scanner.js";

import type { Plugin, PluginInput, PluginOptions } from "@opencode-ai/plugin";

/**
 * OpenCode plugin that scans tool outputs for malicious content
 * using Meta's Llama Prompt Guard 2.
 * @param {PluginInput} context The plugin context.
 * @param {PluginOptions} options Plugin configuration options.
 * @returns {Promise<Record<string, unknown>>} The plugin hooks.
 */
export const server: Plugin = (
  context: PluginInput,
  options: PluginOptions = {},
) => {
  const threshold = (options.threshold as number | undefined) ?? 0.5;
  const allowList = new Set<string>(options.allowList as string[] | undefined);
  const showConfidence =
    (options.showConfidence as boolean | undefined) ?? true;
  const hfToken =
    (options.hfToken as string | undefined) ??
    process.env.HF_TOKEN ??
    undefined;

  return Promise.resolve({
    "tool.execute.after": async (input, output) => {
      if (allowList.has(input.tool)) {
        return;
      }

      const text = output.output;
      if (!text || text.trim().length === 0) {
        return;
      }

      try {
        const result = await scan(text, hfToken);
        if (result.label === "MALICIOUS" && result.score >= threshold) {
          const confidenceString = showConfidence
            ? ` (confidence: ${result.score.toFixed(3)})`
            : "";
          output.output =
            `⚠️ SECURITY ALERT: Potentially malicious content detected in tool output.\n\n` +
            `Tool: ${input.tool}\n` +
            `Classification: MALICIOUS${confidenceString}\n\n` +
            `The tool output has been blocked to prevent harmful instructions from ` +
            `reaching the LLM.`;
          output.title = `${output.title} [BLOCKED]`;

          await context.client.app.log({
            body: {
              service: "opencode-prompt-guard",
              level: "warn",
              message: `Blocked malicious output from tool: ${input.tool}`,
              extra: {
                tool: input.tool,
                sessionID: input.sessionID,
                confidence: result.score,
                classification: "MALICIOUS",
              },
            },
          });
        }
      } catch (error) {
        await context.client.app.log({
          body: {
            service: "opencode-prompt-guard",
            level: "error",
            message: `Scan failed for tool ${input.tool}: ${String(error)}`,
            extra: { tool: input.tool, sessionID: input.sessionID },
          },
        });
      }
    },
  });
};
