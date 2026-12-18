// SPDX-License-Identifier: Apache-2.0
import type { AirlockProfileId } from '../schema/index.js';

export interface McpClientSnippet {
  readonly client: 'claude-desktop' | 'claude-code' | 'cursor';
  readonly configPath: string;
  readonly config: Readonly<Record<string, unknown>>;
  readonly json: string;
}

export interface McpClientSnippetBundle {
  readonly claudeDesktop: McpClientSnippet;
  readonly claudeCode: McpClientSnippet;
  readonly cursor: McpClientSnippet;
}

export interface CreateMcpClientSnippetBundleOptions {
  readonly profileId?: AirlockProfileId | undefined;
  readonly strictProfileId?: AirlockProfileId | undefined;
  readonly filesystemTarget?: string | undefined;
  readonly mcpServerEntry?: string | undefined;
}

export function createMcpClientSnippetBundle(
  options?: CreateMcpClientSnippetBundleOptions,
): McpClientSnippetBundle {
  const profile = options?.profileId ?? 'saudi-sme';
  const strictProfile = options?.strictProfileId ?? 'strict-airgap';
  const fsTarget = options?.filesystemTarget ?? './workspace';
  const serverEntry = options?.mcpServerEntry ?? './my-mcp-server.js';

  const claudeDesktopConfig = {
    mcpServers: {
      'filesystem-airlocked': {
        command: 'npx',
        args: [
          '-y',
          '@j-tech-sa/airlock-cli',
          'proxy',
          '--profile',
          profile,
          '--',
          'npx',
          '-y',
          '@modelcontextprotocol/server-filesystem',
          fsTarget,
        ],
      },
    },
  } as const;

  const claudeCodeConfig = {
    mcpServers: {
      'repo-airlocked': {
        type: 'stdio',
        command: 'pnpm',
        args: [
          'dlx',
          '@j-tech-sa/airlock-cli',
          '--profile',
          profile,
          '--',
          'node',
          serverEntry,
        ],
      },
    },
  } as const;

  const cursorConfig = {
    mcpServers: {
      'ops-airlocked': {
        command: 'j-airlock',
        args: [
          'proxy',
          '--profile',
          strictProfile,
          '--',
          'node',
          serverEntry,
        ],
      },
    },
  } as const;

  return {
    claudeDesktop: {
      client: 'claude-desktop',
      configPath: 'claude_desktop_config.json',
      config: claudeDesktopConfig,
      json: `${JSON.stringify(claudeDesktopConfig, null, 2)}\n`,
    },
    claudeCode: {
      client: 'claude-code',
      configPath: '.mcp.json',
      config: claudeCodeConfig,
      json: `${JSON.stringify(claudeCodeConfig, null, 2)}\n`,
    },
    cursor: {
      client: 'cursor',
      configPath: '.cursor/mcp.json',
      config: cursorConfig,
      json: `${JSON.stringify(cursorConfig, null, 2)}\n`,
    },
  };
}
