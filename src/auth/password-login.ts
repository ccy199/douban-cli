// Logging in with a Douban account (email or phone) and password.
import { stderr } from 'node:process';
import { UA } from '../api/common.js';
import { CliArgumentError } from '../utils/error.js';
import { saveAuthCache } from './cache.js';
import {
  type CaptchaChallenge,
  type CaptchaSolution,
  solveCaptchaInBrowser,
  validateCaptchaChallenge
} from './captcha-bridge.js';
import {
  type ParsedAuthCookies,
  type VerifiedAuthSession,
  asObject,
  authCookiesFromMap,
  collectResponseCookies,
  createSession,
  formatCookieMap
} from './cookies.js';
import { loginWithQr } from './qr-login.js';
import { selectVerifiedSession } from './session.js';

export const PASSWORD_LOGIN_ENDPOINT = 'https://accounts.douban.com/j/mobile/login/basic';
const MAX_PASSWORD_STDIN_BYTES = 1024;
const MAX_CAPTCHA_ROUNDS = 2;

export interface PasswordLoginInput {
  account: string;
  password: string;
}

export interface PasswordLoginOptions {
  fetchImpl?: typeof fetch;
  /** Override the browser captcha bridge, e.g. for tests. */
  solveCaptcha?: (challenge: CaptchaChallenge) => Promise<CaptchaSolution>;
  /** Override the QR fallback when Douban returns uncommon_loc_login. */
  fallbackToQr?: () => Promise<VerifiedAuthSession>;
  log?: (line: string) => void;
}

export interface PasswordInputStream extends AsyncIterable<Buffer | string> {
  isTTY?: boolean;
}

const LOGIN_ERROR_MESSAGES: Record<string, string> = {
  ERR_PASS: '账号或密码错误，请核对后重试',
  UNMATCH_NAMEPASS: '账号或密码错误，请核对后重试',
  NO_ORIGIN_PASS: '请填写密码',
  NO_EMAIL: '请填写邮箱账号',
  NO_NATION_PHONE: '请填写手机号',
  ERR_EMAIL: '邮箱格式不正确',
  ERR_NATION_PHONE: '手机号格式不正确',
  uncommon_loc_login: '豆瓣要求扫码验证非常用登录地点，请改用 douban login --qr 扫码登录',
  unexpect_account_status: '豆瓣账号状态异常，请先在网页版处理后再登录',
  recycled_user: '该豆瓣账号当前不可用，请先在网页版确认'
};

type PasswordLoginOutcome =
  | { kind: 'success'; cookies: ParsedAuthCookies }
  | { kind: 'captcha'; challenge: CaptchaChallenge }
  | { kind: 'qr_required' }
  | { kind: 'failed'; message: string };

/** Read a single-line password from a pipe; passwords never travel in argv or env. */
export async function readPasswordFromStdin(stream: PasswordInputStream): Promise<string> {
  if (stream.isTTY === true) {
    throw new CliArgumentError('--password-stdin 只接受管道或重定向输入；请勿把密码放在命令行参数中');
  }

  const chunks: Buffer[] = [];
  let totalBytes = 0;
  try {
    for await (const chunk of stream) {
      const buffer = Buffer.isBuffer(chunk) ? Buffer.from(chunk) : Buffer.from(chunk, 'utf8');
      totalBytes += buffer.length;
      if (totalBytes > MAX_PASSWORD_STDIN_BYTES) {
        buffer.fill(0);
        throw new CliArgumentError(`密码标准输入不能超过 ${MAX_PASSWORD_STDIN_BYTES / 1024} KiB`);
      }
      chunks.push(buffer);
    }
    return normalizePasswordInput(Buffer.concat(chunks, totalBytes).toString('utf8'));
  } finally {
    for (const chunk of chunks) chunk.fill(0);
  }
}

function normalizePasswordInput(raw: string): string {
  const withoutTrailingNewline = raw.replace(/\r?\n$/, '');
  if (/[\r\n]/.test(withoutTrailingNewline)) {
    throw new CliArgumentError('密码标准输入只能包含一行');
  }
  if (!withoutTrailingNewline) {
    throw new CliArgumentError('密码标准输入为空');
  }
  return withoutTrailingNewline;
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : null;
  } catch {
    return null;
  }
}

function captchaFromPayload(payload: Record<string, unknown> | null): CaptchaChallenge {
  const rawAppId = payload?.tc_app_id;
  const tcAppId = typeof rawAppId === 'string' || typeof rawAppId === 'number'
    ? String(rawAppId).trim()
    : '';
  const touchCapUrl = typeof payload?.touch_cap_url === 'string' ? payload.touch_cap_url.trim() : '';
  return validateCaptchaChallenge({ tcAppId, touchCapUrl });
}

async function requestPasswordLogin(
  input: PasswordLoginInput,
  captcha: (CaptchaSolution & { tcAppId: string }) | undefined,
  cookieJar: Map<string, string>,
  fetchImpl: typeof fetch
): Promise<PasswordLoginOutcome> {
  const body = new URLSearchParams({
    name: input.account,
    password: input.password,
    remember: 'true'
  });
  if (captcha) {
    body.set('ticket', captcha.ticket);
    body.set('randstr', captcha.randstr);
    body.set('tc_app_id', captcha.tcAppId);
  }

  const cookieHeader = formatCookieMap(cookieJar);
  let response: Response;
  try {
    response = await fetchImpl(PASSWORD_LOGIN_ENDPOINT, {
      method: 'POST',
      headers: {
        'User-Agent': UA,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Referer': 'https://accounts.douban.com/passport/login',
        'Origin': 'https://accounts.douban.com',
        ...(cookieHeader ? { Cookie: cookieHeader } : {})
      },
      body: body.toString()
    });
  } catch (error) {
    throw new Error(`无法连接豆瓣登录接口：${error instanceof Error ? error.message : String(error)}`, { cause: error });
  }

  collectResponseCookies(response.headers, cookieJar);
  const parsed = parseJsonObject(await response.text());
  if (!parsed) {
    throw new Error(`豆瓣登录接口返回异常响应（HTTP ${response.status}），请稍后重试`);
  }

  const status = typeof parsed.status === 'string' ? parsed.status : '';
  const message = typeof parsed.message === 'string' ? parsed.message : '';
  const description = typeof parsed.description === 'string' ? parsed.description.trim() : '';

  if (status === 'success') {
    const cookies = authCookiesFromMap(cookieJar);
    if (!cookies) {
      throw new Error('豆瓣登录成功但未返回 dbcl2 会话，请改用浏览器登录或稍后重试');
    }
    return { kind: 'success', cookies };
  }

  if (message === 'captcha_required') {
    return { kind: 'captcha', challenge: captchaFromPayload(asObject(parsed.payload)) };
  }

  if (message === 'uncommon_loc_login') {
    return { kind: 'qr_required' };
  }

  const mapped = LOGIN_ERROR_MESSAGES[message];
  return {
    kind: 'failed',
    message: mapped || description || (message ? `登录失败：${message}` : `登录失败（HTTP ${response.status}）`)
  };
}

/**
 * Log in with an email/phone and password. Douban may answer with a Tencent
 * captcha; it is shown in a local browser page and the ticket is sent back.
 * When Douban requires QR verification for an uncommon location, switch to QR login.
 */
export async function loginWithPassword(
  input: PasswordLoginInput,
  options: PasswordLoginOptions = {}
): Promise<VerifiedAuthSession> {
  const account = input.account.trim();
  if (!account) throw new CliArgumentError('豆瓣账号不能为空');
  if (!input.password) throw new CliArgumentError('豆瓣密码不能为空');

  const fetchImpl = options.fetchImpl ?? fetch;
  const solveCaptcha = options.solveCaptcha
    ?? ((challenge: CaptchaChallenge) => solveCaptchaInBrowser(challenge));
  const log = options.log ?? ((line: string) => stderr.write(`${line}\n`));
  const fallbackToQr = options.fallbackToQr ?? (() => loginWithQr({ fetchImpl, log }));
  const cookieJar = new Map<string, string>();

  let outcome = await requestPasswordLogin({ account, password: input.password }, undefined, cookieJar, fetchImpl);
  for (let round = 0; outcome.kind === 'captcha' && round < MAX_CAPTCHA_ROUNDS; round += 1) {
    const challenge = outcome.challenge;
    const solution = await solveCaptcha(challenge);
    outcome = await requestPasswordLogin(
      { account, password: input.password },
      { ...solution, tcAppId: challenge.tcAppId },
      cookieJar,
      fetchImpl
    );
  }

  if (outcome.kind === 'captcha') {
    throw new Error('豆瓣仍要求验证码，请稍后重试或改用 douban login 浏览器登录');
  }
  if (outcome.kind === 'qr_required') {
    log('豆瓣提示非常用登录地，已自动切换为豆瓣 App 扫码登录...');
    return await fallbackToQr();
  }
  if (outcome.kind === 'failed') {
    throw new Error(outcome.message);
  }

  const session = createSession(outcome.cookies.dbcl2, outcome.cookies.ck, 'Password login');
  const verified = await selectVerifiedSession([session]);
  saveAuthCache(verified);
  return verified;
}
