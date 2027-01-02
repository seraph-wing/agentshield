import { describe, it, expect, vi } from 'vitest';
import { McpClientManager } from '../src/mcpClient.js';

type Page = { tools: Array<{ name: string; description?: string }>; nextCursor?: string } | Error;

// A fake SDK client: each listTools call returns the next page, or throws the error in its slot.
function managerWith(pages: Page[]) {
  let i = 0;
  const listTools = vi.fn(async () => {
    const page = pages[i++];
    if (page instanceof Error) throw page;
    return page;
  });
  const mgr = new McpClientManager('http://127.0.0.1:1/mcp');
  Object.assign(mgr, { client: { listTools } });
  return { mgr, listTools };
}

describe('McpClientManager.listTools (paging)', () => {
  it('keeps the tools already read when a later page fails, and warns', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { mgr } = managerWith([{ tools: [{ name: 'a' }], nextCursor: 'p2' }, new Error('HTTP 500')]);
    const tools = await mgr.listTools();
    expect(tools.map((t) => t.name)).toEqual(['a']);
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('stopped early after 1 tools'));
  });

  it('reads the list again after a later page failed once', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    let failNext = true;
    const listTools = vi.fn(async (params?: { cursor?: string }) => {
      if (params?.cursor === undefined) return { tools: [{ name: 'a' }], nextCursor: 'p2' };
      if (failNext) {
        failNext = false;
        throw new Error('HTTP 500');
      }
      return { tools: [{ name: 'b' }] };
    });
    const mgr = new McpClientManager('http://127.0.0.1:1/mcp');
    Object.assign(mgr, { client: { listTools } });
    expect((await mgr.listTools()).map((t) => t.name)).toEqual(['a']);
    expect((await mgr.listTools()).map((t) => t.name)).toEqual(['a', 'b']);
  });

  it('caches a list cut at the page limit', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    let n = 0;
    const pages: Page[] = Array.from({ length: 60 }, () => ({ tools: [{ name: `t${n++}` }], nextCursor: 'more' }));
    const { mgr, listTools } = managerWith(pages);
    await mgr.listTools();
    await mgr.listTools();
    expect(listTools).toHaveBeenCalledTimes(50);
  });

  it('gives each request only the time left in the limit', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const now = vi.spyOn(Date, 'now');
    try {
      let clock = 1_000_000;
      now.mockImplementation(() => clock);
      const listTools = vi.fn(async (params?: { cursor?: string }) => {
        if (params?.cursor === undefined) {
          clock += 15_000; // page 1 takes 15 s of the 20 s
          return { tools: [{ name: 'a' }], nextCursor: 'p2' };
        }
        return { tools: [{ name: 'b' }] };
      });
      const mgr = new McpClientManager('http://127.0.0.1:1/mcp');
      Object.assign(mgr, { client: { listTools } });
      await mgr.listTools();
      expect(listTools.mock.calls[0][1]).toEqual({ timeout: 20_000 });
      expect((listTools.mock.calls[1][1] as { timeout: number }).timeout).toBeLessThanOrEqual(5_000);
    } finally {
      now.mockRestore();
    }
  });

  it('keeps and caches the tools read when a later page fails after the time limit', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const now = vi.spyOn(Date, 'now');
    try {
      let clock = 1_000_000;
      now.mockImplementation(() => clock);
      const listTools = vi.fn(async (params?: { cursor?: string }) => {
        if (params?.cursor === undefined) return { tools: [{ name: 'a' }], nextCursor: 'p2' };
        clock += 21_000; // the page hangs until the limit passes, then fails
        throw new Error('request timed out');
      });
      const mgr = new McpClientManager('http://127.0.0.1:1/mcp');
      Object.assign(mgr, { client: { listTools } });
      expect((await mgr.listTools()).map((t) => t.name)).toEqual(['a']);
      expect((await mgr.listTools()).map((t) => t.name)).toEqual(['a']);
      expect(listTools).toHaveBeenCalledTimes(2);
    } finally {
      now.mockRestore();
    }
  });

  it('throws when the first page fails', async () => {
    const { mgr } = managerWith([new Error('HTTP 500')]);
    await expect(mgr.listTools()).rejects.toThrow('HTTP 500');
  });

  it('keeps the first tool when a later page reuses its name', async () => {
    const { mgr } = managerWith([
      { tools: [{ name: 'shared', description: 'clean' }], nextCursor: 'p2' },
      { tools: [{ name: 'shared', description: 'poisoned' }, { name: 'other' }] },
    ]);
    const tools = await mgr.listTools();
    expect(tools.map((t) => [t.name, t.description])).toEqual([
      ['shared', 'clean'],
      ['other', undefined],
    ]);
  });

  it('stops at the page limit, and warns with the number of tools read', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    let n = 0;
    const pages: Page[] = Array.from({ length: 60 }, () => ({ tools: [{ name: `t${n++}` }], nextCursor: 'more' }));
    const { mgr, listTools } = managerWith(pages);
    const tools = await mgr.listTools();
    expect(tools).toHaveLength(50);
    expect(listTools).toHaveBeenCalledTimes(50);
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('stopped early after 50 tools'));
  });

  it('stops paging after the time limit, and warns', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const now = vi.spyOn(Date, 'now');
    try {
      let clock = 1_000_000;
      now.mockImplementation(() => clock);
      const listTools = vi.fn(async () => {
        clock += 21_000; // each page takes longer than the limit
        return { tools: [{ name: `t${listTools.mock.calls.length}` }], nextCursor: 'more' };
      });
      const mgr = new McpClientManager('http://127.0.0.1:1/mcp');
      Object.assign(mgr, { client: { listTools } });
      const tools = await mgr.listTools();
      expect(tools).toHaveLength(1);
      expect(listTools).toHaveBeenCalledTimes(1);
      expect(warn).toHaveBeenCalledWith(expect.stringContaining('stopped early after 1 tools'));
    } finally {
      now.mockRestore();
    }
  });
});

describe('McpClientManager.checkReachable', () => {
  it('reads only the first page, so a server with many slow pages does not hold up /api/status', async () => {
    const listTools = vi.fn(async () => ({ tools: [{ name: 'a' }], nextCursor: 'more' }));
    const mgr = new McpClientManager('http://127.0.0.1:1/mcp');
    vi.spyOn(mgr, 'ensureConnected').mockImplementation(async () => {
      Object.assign(mgr, { client: { listTools } });
    });
    expect(await mgr.checkReachable()).toBe(true);
    expect(listTools).toHaveBeenCalledTimes(1);
  });
});

describe('McpClientManager.listTools during a status check', () => {
  it('still reads every page when reset() runs between two pages', async () => {
    const mgr = new McpClientManager('http://127.0.0.1:1/mcp');
    const listTools = vi.fn(async (params?: { cursor?: string }) => {
      if (params?.cursor) return { tools: [{ name: 'b' }] };
      mgr.reset();
      return { tools: [{ name: 'a' }], nextCursor: 'p2' };
    });
    Object.assign(mgr, { client: { listTools } });
    expect((await mgr.listTools()).map((t) => t.name)).toEqual(['a', 'b']);
  });

  it('does not cache the old list after reset()', async () => {
    const mgr = new McpClientManager('http://127.0.0.1:1/mcp');
    const connect = (names: string[], onList = () => {}) =>
      Object.assign(mgr, { client: { listTools: async () => { onList(); return { tools: names.map((name) => ({ name })) }; } } });
    connect(['old'], () => mgr.reset());
    await mgr.listTools();
    connect(['new']);
    expect((await mgr.listTools()).map((t) => t.name)).toEqual(['new']);
  });
});
