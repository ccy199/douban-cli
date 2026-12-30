import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { Command } from 'commander';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

let tempHome = '';
let originalHome: string | undefined;
let originalCliHome: string | undefined;
let originalExitCode: string | number | null | undefined;

const PASSWORD_LOGIN_URL = 'https://accounts.douban.com/j/mobile/login/basic';
const CAPTCHA_CHALLENGE = {
  tcAppId: '2044348370',
  touchCapUrl: 'https://turing.captcha.qcloud.com/TCaptcha.js'
};

beforeEach(() => {
  originalHome = process.env.HOME;
  originalCliHome = process.env.DOUBAN_CLI_HOME;
  originalExitCode = process.exitCode;
  process.exitCode = undefined;
  tempHome = mkdtempSync(path.join(os.tmpdir(), 'douban-password-'));
  process.env.HOME = tempHome;
  process.env.DOUBAN_CLI_HOME = path.join(tempHome, 'storage');
  vi.resetModules();
});

afterEach(() => {
  if (originalHome === undefined) delete process.env.HOME;
  else process.env.HOME = originalHome;
  if (originalCliHome === undefined) delete process.env.DOUBAN_CLI_HOME;
  else process.env.DOUBAN_CLI_HOME = originalCliHome;
  process.exitCode = originalExitCode;
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  vi.resetModules();
  rmSync(tempHome, { recursive: true, force: true });
});

function profileHtml(id: string, name: string): string {
  return `<title>${name}</title><a class="lnk-mine" href="https://www.douban.com/people/${id}/">${name}</a>`;
}

function jsonResponse(payload: unknown, cookies: string[] = []): Response {
  const headers = new Headers({ 'Content-Type': 'application/json; charset=utf-8' });
  for (const cookie of cookies) headers.append('set-cookie', cookie);
  return new Response(JSON.stringify(payload), { status: 200, headers });
}

function passwordStream(contents: string, isTTY = false): Readable & { isTTY?: boolean } {
  const stream = Readable.from([contents]) as Readable & { isTTY?: boolean };
  stream.isTTY = isTTY;
  return stream;
}

describe('password login', () => {
  it('logs in with account and password and saves the dbcl2 session', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse({ status: 'success', payload: { account_info: { id: '42' } } }, [
        'dbcl2="alice:hash"; Domain=.douban.com; Path=/; HttpOnly',
        'ck=csrf-token; Path=/'
      ]))
      .mockResolvedValueOnce(new Response(profileHtml('alice', 'Alice'), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const auth = await import('../auth/index.ts');

    const session = await auth.loginWithPassword({
      account: ' alice@example.com ',
      password: 's3cret pass'
    });

    expect(session).toMatchObject({
      accountId: 'alice',
      accountName: 'Alice',
      source: 'Password login',
      cookies: 'dbcl2=alice:hash; ck=csrf-token'
    });
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(PASSWORD_LOGIN_URL);
    expect(init.method).toBe('POST');
    const body = new URLSearchParams(String(init.body));
    expect(body.get('name')).toBe('alice@example.com');
    expect(body.get('password')).toBe('s3cret pass');
    expect(body.get('remember')).toBe('true');
    const profileHeaders = new Headers((fetchMock.mock.calls[1]?.[1] as RequestInit).headers);
    expect(profileHeaders.get('cookie')).toContain('dbcl2=alice:hash');
    expect(existsSync(path.join(tempHome, 'storage', 'auth.json'))).toBe(true);
    await expect(auth.getOptionalSessionCookies()).resolves.toBe('dbcl2=alice:hash; ck=csrf-token');
  });

  it('shows the Tencent captcha through the bridge and retries with the ticket and bid cookie', async () => {
    const solveCaptcha = vi.fn().mockResolvedValue({ ticket: 'ticket-1', randstr: 'rand-1' });
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse({
        status: 'failed',
        message: 'captcha_required',
        description: '需要验证码',
        payload: { tc_app_id: CAPTCHA_CHALLENGE.tcAppId, touch_cap_url: CAPTCHA_CHALLENGE.touchCapUrl }
      }, ['bid=session-bid-1; Domain=.douban.com; Path=/']))
      .mockResolvedValueOnce(jsonResponse({ status: 'success' }, ['dbcl2="alice:hash"; Path=/']))
      .mockResolvedValueOnce(new Response(profileHtml('alice', 'Alice'), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const auth = await import('../auth/index.ts');

    const session = await auth.loginWithPassword(
      { account: 'alice@example.com', password: 'pw' },
      { solveCaptcha }
    );

    expect(solveCaptcha).toHaveBeenCalledWith(CAPTCHA_CHALLENGE);
    const retryInit = fetchMock.mock.calls[1]?.[1] as RequestInit;
    const retryBody = new URLSearchParams(String(retryInit.body));
    expect(retryBody.get('ticket')).toBe('ticket-1');
    expect(retryBody.get('randstr')).toBe('rand-1');
    expect(retryBody.get('tc_app_id')).toBe(CAPTCHA_CHALLENGE.tcAppId);
    expect(retryBody.get('password')).toBe('pw');
    expect(new Headers(retryInit.headers).get('cookie')).toContain('bid=session-bid-1');
    expect(session.accountId).toBe('alice');
  });

  it('falls back to QR login when Douban rejects password login as an uncommon location', async () => {
    const qrSession = {
      dbcl2: 'qr:hash',
      cookies: 'dbcl2=qr:hash',
      source: 'QR login',
      accountId: 'alice',
      accountName: 'Alice',
      updatedAt: new Date().toISOString()
    };
    const fallbackToQr = vi.fn().mockResolvedValue(qrSession);
    const logs: string[] = [];
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(jsonResponse({
      status: 'failed',
      message: 'uncommon_loc_login',
      description: '非常用登录地点'
    })));
    const auth = await import('../auth/index.ts');

    const session = await auth.loginWithPassword(
      { account: 'alice@example.com', password: 'pw' },
      { fallbackToQr, log: (line) => logs.push(line) }
    );

    expect(fallbackToQr).toHaveBeenCalledOnce();
    expect(logs.join('\n')).toContain('扫码登录');
    expect(session).toEqual(qrSession);
  });

  it('reports a wrong password without echoing the password', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(jsonResponse({
      status: 'failed',
      message: 'ERR_PASS',
      description: '登录密码错误'
    })));
    const auth = await import('../auth/index.ts');

    let message = '';
    try {
      await auth.loginWithPassword({ account: 'alice@example.com', password: 'do-not-leak' });
    } catch (error) {
      message = error instanceof Error ? error.message : String(error);
    }
    expect(message).toContain('账号或密码错误');
    expect(message).not.toContain('do-not-leak');
  });

  it('refuses a captcha script outside Tencent domains before opening a browser', async () => {
    const solveCaptcha = vi.fn();
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(jsonResponse({
      status: 'failed',
      message: 'captcha_required',
      payload: { tc_app_id: '2044348370', touch_cap_url: 'https://evil.example/TCaptcha.js' }
    })));
    const auth = await import('../auth/index.ts');

    await expect(auth.loginWithPassword(
      { account: 'alice@example.com', password: 'pw' },
      { solveCaptcha }
    )).rejects.toThrow('不在腾讯域名下');
    expect(solveCaptcha).not.toHaveBeenCalled();
  });

  it('stops when the captcha is cancelled', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(jsonResponse({
      status: 'failed',
      message: 'captcha_required',
      payload: { tc_app_id: CAPTCHA_CHALLENGE.tcAppId, touch_cap_url: CAPTCHA_CHALLENGE.touchCapUrl }
    })));
    const auth = await import('../auth/index.ts');

    await expect(auth.loginWithPassword(
      { account: 'alice@example.com', password: 'pw' },
      { solveCaptcha: vi.fn().mockRejectedValue(new Error('验证码未通过或已取消，登录已中止')) }
    )).rejects.toThrow('验证码未通过或已取消');
  });
});

describe('password stdin', () => {
  it('reads a single-line password from a pipe', async () => {
    const auth = await import('../auth/index.ts');
    await expect(auth.readPasswordFromStdin(passwordStream('my-secret\n'))).resolves.toBe('my-secret');
    await expect(auth.readPasswordFromStdin(passwordStream('no-newline'))).resolves.toBe('no-newline');
  });

  it('rejects terminals, empty input and multiple lines', async () => {
    const auth = await import('../auth/index.ts');
    await expect(auth.readPasswordFromStdin(passwordStream('secret', true)))
      .rejects.toThrow('--password-stdin 只接受管道或重定向输入');
    await expect(auth.readPasswordFromStdin(passwordStream('\n')))
      .rejects.toThrow('密码标准输入为空');
    await expect(auth.readPasswordFromStdin(passwordStream('first\nsecond\n')))
      .rejects.toThrow('只能包含一行');
  });
});

describe('captcha bridge', () => {
  it('validates the captcha app id and script origin', async () => {
    const auth = await import('../auth/index.ts');
    expect(auth.validateCaptchaChallenge(CAPTCHA_CHALLENGE)).toEqual(CAPTCHA_CHALLENGE);
    expect(() => auth.validateCaptchaChallenge({ ...CAPTCHA_CHALLENGE, touchCapUrl: 'http://turing.captcha.qcloud.com/TCaptcha.js' }))
      .toThrow('不在腾讯域名下');
    expect(() => auth.validateCaptchaChallenge({ ...CAPTCHA_CHALLENGE, touchCapUrl: 'https://qcloud.com.evil.example/TCaptcha.js' }))
      .toThrow('不在腾讯域名下');
    expect(() => auth.validateCaptchaChallenge({ ...CAPTCHA_CHALLENGE, tcAppId: 'bad app id' }))
      .toThrow('app id 无效');
  });

  it('serves a local captcha page and resolves with the posted ticket', async () => {
    const auth = await import('../auth/index.ts');
    const openUrl = vi.fn();
    const solution = auth.solveCaptchaInBrowser(CAPTCHA_CHALLENGE, {
      timeoutMs: 5000,
      log: () => undefined,
      openUrl
    });
    await vi.waitFor(() => expect(openUrl).toHaveBeenCalledOnce());
    const pageUrl = openUrl.mock.calls[0]?.[0] as string;
    expect(pageUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/[0-9a-f]{32}$/);

    const page = await fetch(pageUrl);
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain('TencentCaptcha');
    expect(html).toContain(CAPTCHA_CHALLENGE.touchCapUrl);
    expect(html).toContain(CAPTCHA_CHALLENGE.tcAppId);

    const wrongToken = await fetch(`${new URL(pageUrl).origin}/deadbeef/result`, {
      method: 'POST',
      body: JSON.stringify({ ret: 0, ticket: 'x', randstr: 'y' })
    });
    expect(wrongToken.status).toBe(404);

    const result = await fetch(`${pageUrl}/result`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ret: 0, ticket: 'ticket-abc', randstr: 'rand-xyz' })
    });
    expect(result.status).toBe(200);
    await expect(solution).resolves.toEqual({ ticket: 'ticket-abc', randstr: 'rand-xyz' });
  });

  it('rejects when the user closes or fails the captcha', async () => {
    const auth = await import('../auth/index.ts');
    const openUrl = vi.fn();
    const solution = auth.solveCaptchaInBrowser(CAPTCHA_CHALLENGE, {
      timeoutMs: 5000,
      log: () => undefined,
      openUrl
    });
    await vi.waitFor(() => expect(openUrl).toHaveBeenCalledOnce());
    const pageUrl = openUrl.mock.calls[0]?.[0] as string;
    const rejection = expect(solution).rejects.toThrow('验证码未通过或已取消');

    const result = await fetch(`${pageUrl}/result`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ret: 1 })
    });
    expect(result.status).toBe(200);
    await rejection;
  });

  it('times out when nobody completes the captcha', async () => {
    const auth = await import('../auth/index.ts');
    await expect(auth.solveCaptchaInBrowser(CAPTCHA_CHALLENGE, {
      timeoutMs: 80,
      log: () => undefined,
      openUrl: () => undefined
    })).rejects.toThrow('等待验证码超时');
  });
});

describe('login command password options', () => {
  it('advertises password login without a raw password argument', async () => {
    const { registerAuthCommands } = await import('../commands/auth.ts');
    const program = new Command();
    registerAuthCommands(program);

    const login = program.commands.find((command) => command.name() === 'login');
    const optionNames = login?.options.map((option) => option.long) ?? [];
    expect(optionNames).toEqual(expect.arrayContaining(['--qr', '--password', '--account', '--password-stdin']));
    expect(optionNames).not.toContain('--password-value');
    expect(login?.description()).toBe('登录：读取浏览器里已登录的豆瓣、扫码、账号密码或导入 Cookie');
  });

  it('rejects mixing password login with browser or cookie options', async () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const { registerAuthCommands } = await import('../commands/auth.ts');
    const program = new Command();
    registerAuthCommands(program);

    await program.parseAsync(['node', 'douban', 'login', '--password', '--browser', 'chrome']);
    expect(process.exitCode).toBe(1);
    expect(consoleError.mock.calls.map((call) => String(call[0])).join('\n'))
      .toContain('--password 不能与 --browser');

    process.exitCode = undefined;
    await program.parseAsync(['node', 'douban', 'login', '--account', 'alice@example.com']);
    expect(process.exitCode).toBe(1);
    expect(consoleError.mock.calls.map((call) => String(call[0])).join('\n'))
      .toContain('需要与 --password 一起使用');

    process.exitCode = undefined;
    await program.parseAsync(['node', 'douban', 'login', '--qr', '--password']);
    expect(process.exitCode).toBe(1);
    expect(consoleError.mock.calls.map((call) => String(call[0])).join('\n'))
      .toContain('--qr 不能与 --password');
  });
});

describe('QR login', () => {
  const qrImgUrl = 'https://img9.doubanio.com/dae/qrgen/v2/test-qr.png';
  const fakePng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  it('rejects QR image URLs outside doubanio.com', async () => {
    const auth = await import('../auth/index.ts');
    expect(auth.validateQrImageUrl(qrImgUrl)).toBe(qrImgUrl);
    expect(() => auth.validateQrImageUrl('https://evil.example/qr.png')).toThrow('二维码图片地址无效');
    expect(() => auth.validateQrImageUrl('http://img9.doubanio.com/qr.png')).toThrow('二维码图片地址无效');
  });

  it('serves the QR image locally, polls status until login and saves the session', async () => {
    let pageUrl = '';
    const realFetch = globalThis.fetch;
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse({
        status: 'success',
        payload: { code: 'douban-qrlogin|abc123', img: qrImgUrl }
      }, ['bid=qr-bid-1; Domain=.douban.com; Path=/']))
      .mockResolvedValueOnce(new Response(fakePng, { status: 200, headers: { 'Content-Type': 'image/png' } }))
      .mockResolvedValueOnce(jsonResponse({ status: 'success', payload: { login_status: 'pending' } }))
      .mockResolvedValueOnce(jsonResponse({ status: 'success', payload: { login_status: 'scan' } }))
      .mockResolvedValueOnce(jsonResponse({ status: 'success', payload: { login_status: 'login' } }, [
        'dbcl2="alice:qr-secret"; Domain=.douban.com; Path=/; HttpOnly',
        'ck=qr-ck; Path=/'
      ]))
      .mockResolvedValueOnce(new Response(profileHtml('alice', 'Alice'), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const logs: string[] = [];
    const auth = await import('../auth/index.ts');

    let inspectedLocalPage = false;
    const session = await auth.loginWithQr({
      pollIntervalMs: 1,
      timeoutMs: 5000,
      log: (line) => logs.push(line),
      openUrl: (url) => { pageUrl = url; },
      sleep: async () => {
        if (!inspectedLocalPage && pageUrl) {
          inspectedLocalPage = true;
          const pageRes = await realFetch(pageUrl);
          expect(pageRes.status).toBe(200);
          expect(await pageRes.text()).toContain('豆瓣 App 扫码登录');
          const pngRes = await realFetch(`${pageUrl}/qr.png`);
          expect(pngRes.status).toBe(200);
          expect(Buffer.from(await pngRes.arrayBuffer())).toEqual(fakePng);
          const statusRes = await realFetch(`${pageUrl}/status`);
          expect(await statusRes.json()).toEqual({ status: 'pending' });
          const wrongRes = await realFetch(`${new URL(pageUrl).origin}/wrong/qr.png`);
          expect(wrongRes.status).toBe(404);
        }
      }
    });

    expect(inspectedLocalPage).toBe(true);
    expect(logs.join('\n')).toContain('已扫码，请在豆瓣 App 上确认登录');
    expect(session).toMatchObject({
      accountId: 'alice',
      accountName: 'Alice',
      source: 'QR login',
      cookies: 'dbcl2=alice:qr-secret; ck=qr-ck'
    });
    const imgHeaders = new Headers((fetchMock.mock.calls[1]?.[1] as RequestInit).headers);
    expect(imgHeaders.get('referer')).toBe('https://accounts.douban.com/');
    const statusHeaders = new Headers((fetchMock.mock.calls[2]?.[1] as RequestInit).headers);
    expect(statusHeaders.get('cookie')).toContain('bid=qr-bid-1');
    expect(existsSync(path.join(tempHome, 'storage', 'auth.json'))).toBe(true);
  });

  it('fails clearly when QR code expires or is cancelled', async () => {
    const auth = await import('../auth/index.ts');

    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(jsonResponse({ status: 'success', payload: { code: 'c1', img: qrImgUrl } }))
      .mockResolvedValueOnce(new Response(fakePng, { status: 200 }))
      .mockResolvedValueOnce(jsonResponse({ status: 'success', payload: { login_status: 'cancel' } })));
    await expect(auth.loginWithQr({
      pollIntervalMs: 1,
      timeoutMs: 5000,
      log: () => undefined,
      openUrl: () => undefined,
      sleep: async () => undefined
    })).rejects.toThrow('已在手机端取消扫码登录');

    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(jsonResponse({ status: 'success', payload: { code: 'c2', img: qrImgUrl } }))
      .mockResolvedValueOnce(new Response(fakePng, { status: 200 }))
      .mockResolvedValueOnce(jsonResponse({ status: 'success', payload: { login_status: 'invalid' } })));
    await expect(auth.loginWithQr({
      pollIntervalMs: 1,
      timeoutMs: 5000,
      log: () => undefined,
      openUrl: () => undefined,
      sleep: async () => undefined
    })).rejects.toThrow('登录二维码已过期');
  });
});
