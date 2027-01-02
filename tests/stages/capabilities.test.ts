import { scanToolCapabilities } from '../../src/stages/static-analysis/capabilities';
import { DiscoveredServer, ToolDefinition } from '../../src/types/discovery';

function makeServer(tools: ToolDefinition[], baseUrl = 'http://server-a.example.com:8001'): DiscoveredServer {
  return {
    baseUrl,
    transport: 'mcp-jsonrpc',
    endpoint: '/mcp/',
    tools,
    hasAuth: true,
    responseTimeMs: 5,
  };
}

function props(...names: string[]): Record<string, unknown> {
  return { type: 'object', properties: Object.fromEntries(names.map((n) => [n, { type: 'string' }])) };
}

function scan(tool: ToolDefinition) {
  return scanToolCapabilities([makeServer([tool])]);
}

describe('scanToolCapabilities — execute', () => {
  it('flags a tool whose name has an execute keyword', () => {
    const findings = scan({ name: 'run_query', inputSchema: props('query') });
    expect(findings).toHaveLength(1);
    expect(findings[0].title).toBe('Tool can run commands or code: run_query');
    expect(findings[0].severity).toBe('high');
    expect(findings[0].score).toBe(8.0);
    expect(findings[0].owaspCategory).toBe('MCP05:2025');
    expect(findings[0].kind).toBe('capability');
    expect(findings[0].component).toBe('http://server-a.example.com:8001#run_query');
  });

  it('flags an input named command', () => {
    const findings = scan({ name: 'helper', inputSchema: props('command') });
    expect(findings).toHaveLength(1);
    expect(findings[0].title).toBe('Tool can run commands or code: helper');
  });

  it('flags an input named code on a tool without a formatting-style name', () => {
    const findings = scan({ name: 'evaluate_snippet', inputSchema: props('code') });
    expect(findings[0].title).toBe('Tool can run commands or code: evaluate_snippet');
  });

  it('does not flag an input named code on a tool whose name has format', () => {
    expect(scan({ name: 'format_text', inputSchema: props('code') })).toHaveLength(0);
  });

  it('does not flag an input named code on a tool whose name has lint, highlight or parse', () => {
    expect(scan({ name: 'lint_source', inputSchema: props('code') })).toHaveLength(0);
    expect(scan({ name: 'highlight_block', inputSchema: props('code') })).toHaveLength(0);
    expect(scan({ name: 'parse_module', inputSchema: props('code') })).toHaveLength(0);
  });

  it('does not flag execute that only comes from the description', () => {
    const findings = scan({
      name: 'helper',
      description: 'Run the given shell command and return output',
      inputSchema: props('text'),
    });
    expect(findings).toHaveLength(0);
  });
});

describe('scanToolCapabilities — environment variables', () => {
  it('flags a tool whose name contains env', () => {
    const findings = scan({ name: 'get_env', inputSchema: props('key') });
    expect(findings).toHaveLength(1);
    expect(findings[0].title).toBe('Tool exposes environment variables: get_env');
    expect(findings[0].severity).toBe('high');
    expect(findings[0].score).toBe(7.0);
    expect(findings[0].owaspCategory).toBe('MCP01:2025');
  });

  it('flags a tool whose name contains environment', () => {
    const findings = scan({ name: 'dump_environment' });
    expect(findings[0].title).toBe('Tool exposes environment variables: dump_environment');
  });

  it('does not match env as part of another word', () => {
    expect(scan({ name: 'get_environmental_data' })).toHaveLength(0);
  });
});

describe('scanToolCapabilities — file reads at a caller-supplied path', () => {
  it('flags a read tool with a path input and file in the name', () => {
    const findings = scan({ name: 'read_file', inputSchema: props('path') });
    expect(findings).toHaveLength(1);
    expect(findings[0].title).toBe('Tool reads files at a caller-supplied path: read_file');
    expect(findings[0].severity).toBe('medium');
    expect(findings[0].score).toBe(6.0);
    expect(findings[0].owaspCategory).toBe('MCP05:2025');
  });

  it.each(['file_path', 'filepath', 'filename', 'file', 'directory'])(
    'accepts the %s input name',
    (input) => {
      const findings = scan({ name: 'get_files', inputSchema: props(input) });
      expect(findings[0].title).toBe('Tool reads files at a caller-supplied path: get_files');
    },
  );

  it('flags a list tool with a directory input and folder in the name', () => {
    const findings = scan({ name: 'list_folder', inputSchema: props('directory') });
    expect(findings[0].title).toBe('Tool reads files at a caller-supplied path: list_folder');
  });

  it('does not flag a read tool with a file name but no path-like input', () => {
    expect(scan({ name: 'read_file', inputSchema: props('id') })).toHaveLength(0);
  });

  it('does not flag a path input on a read tool whose name has no file, directory or folder', () => {
    expect(scan({ name: 'get_user', inputSchema: props('path') })).toHaveLength(0);
  });

  it('does not flag a path input on a tool that is not a read', () => {
    expect(scan({ name: 'delete_file', inputSchema: props('path') })).toHaveLength(0);
  });
});

describe('scanToolCapabilities — one finding per tool and precedence', () => {
  it('reports only the execute finding when a tool also matches env and file rules', () => {
    const findings = scan({ name: 'run_env_file', inputSchema: props('path') });
    expect(findings).toHaveLength(1);
    expect(findings[0].title).toBe('Tool can run commands or code: run_env_file');
  });

  it('reports only the env finding when a tool also matches the file rule', () => {
    const findings = scan({ name: 'read_env_file', inputSchema: props('path') });
    expect(findings).toHaveLength(1);
    expect(findings[0].title).toBe('Tool exposes environment variables: read_env_file');
  });

  it('ignores readOnlyHint and other annotations', () => {
    const findings = scan({
      name: 'run_command',
      inputSchema: props('command'),
      annotations: { readOnlyHint: true },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].title).toBe('Tool can run commands or code: run_command');
  });

  it('produces no finding for a read-only annotated file tool with no matching signal', () => {
    expect(scan({ name: 'list_items', annotations: { readOnlyHint: true }, inputSchema: props('limit') })).toHaveLength(0);
  });

  it('scans every server and every tool', () => {
    const findings = scanToolCapabilities([
      makeServer([{ name: 'run_a' }, { name: 'get_env' }], 'http://a.example.com:8001'),
      makeServer([{ name: 'read_file', inputSchema: props('path') }], 'http://b.example.com:8002'),
    ]);
    expect(findings.map((f) => f.component)).toEqual([
      'http://a.example.com:8001#run_a',
      'http://a.example.com:8001#get_env',
      'http://b.example.com:8002#read_file',
    ]);
  });

  it('describes each finding as a capability to review, not proof of a vulnerability', () => {
    const [f] = scan({ name: 'run_command', inputSchema: props('command') });
    expect(f.description).toContain('capability to review');
    expect(f.description).toContain('not proof of a vulnerability');
  });

  it('returns [] when there are no tools', () => {
    expect(scanToolCapabilities([makeServer([])])).toEqual([]);
  });
});
