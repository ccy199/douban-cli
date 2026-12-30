// Logging in by scanning Douban's QR code with the Douban mobile app.
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { stderr } from 'node:process';
import { UA } from '../api/common.js';
import type { BrowserName } from './browser-cookies.js';
import { openUrlInBrowser } from './browser-open.js';
import { saveAuthCache } from './cache.js';
import {
  type VerifiedAuthSession,
  asObject,
  authCookiesFromMap,
  collectResponseCookies,
  createSession,
  formatCookieMap
} from './cookies.js';
import { selectVerifiedSession } from './session.js';

export const QR_CODE_ENDPOINT = 'https://accounts.douban.com/j/mobile/login/qrlogin_code';
export const QR_STATUS_ENDPOINT = 'https://accounts.douban.com/j/mobile/login/qrlogin_status';
export const DEFAULT_QR_TIMEOUT_MS = 180_000;
export const DEFAULT_QR_POLL_MS = 2_000;

const QR_IMAGE_URL_PATTERN = /^https:\/\/(?:[\w-]+\.)*doubanio\.com\//i;
const PASSPORT_REFERER = 'https://accounts.douban.com/passport/login';

type QrUiStatus = 'pending' | 'scan' | 'login' | 'invalid' | 'cancel' | 'error';

export interface QrLoginOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  pollIntervalMs?: number;
  browser?: BrowserName;
  openUrl?: (url: string, browser?: BrowserName) => void;
  log?: (line: string) => void;
  sleep?: (ms: number) => Promise<void>;
}

interface QrCodePayload {
  code: string;
  imageUrl: string;
}

interface LocalQrServer {
  url: string;
  setStatus: (status: QrUiStatus) => void;
  close: () => void;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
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

/** Reject QR image URLs outside Douban's image CDN before fetching them. */
export function validateQrImageUrl(url: string): string {
  const normalized = url.trim();
  if (!QR_IMAGE_URL_PATTERN.test(normalized)) {
    throw new Error('豆瓣返回的二维码图片地址无效，已阻止加载');
  }
  return normalized;
}

function renderQrPage(token: string): string {
  const statusUrl = JSON.stringify(`/${token}/status`).replace(/</g, '\\u003c');
  const imageUrl = `/${token}/qr.png`;

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>豆瓣登录 · 扫码确认</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif; background: #f6f7f9; color: #1f2328; display: flex; min-height: 100vh; margin: 0; align-items: center; justify-content: center; }
  main { background: #fff; border-radius: 12px; box-shadow: 0 8px 30px rgba(0, 0, 0, .08); padding: 28px 32px; max-width: 420px; margin: 16px; text-align: center; }
  h1 { font-size: 18px; margin: 0 0 8px; }
  p { margin: 8px 0; color: #57606a; line-height: 1.6; }
  .qr { width: 220px; height: 220px; margin: 16px auto; display: block; border: 1px solid #d0d7de; border-radius: 8px; background: #fff; image-rendering: pixelated; }
  #status { font-weight: 600; color: #1f2328; }
  #status.ok { color: #1a7f37; }
  #status.fail { color: #cf222e; }
</style>
</head>
<body>
<main>
  <h1>豆瓣 App 扫码登录</h1>
  <p>请打开手机上的豆瓣 App，扫描下方二维码并确认登录。</p>
  <img class="qr" src="${imageUrl}" alt="豆瓣扫码登录二维码">
  <p id="status">等待扫码…</p>
</main>
<script>
(function () {
  var statusUrl = ${statusUrl};
  var statusEl = document.getElementById('status');
  var labels = {
    pending: ['等待扫码…', ''],
    scan: ['已扫码，请在豆瓣 App 上确认登录…', ''],
    login: ['登录成功，终端已保存登录态；此页面可以关闭。', 'ok'],
    invalid: ['二维码已过期，请回到终端重新运行 douban login --qr。', 'fail'],
    cancel: ['已在手机端取消登录，请回到终端重试。', 'fail'],
    error: ['登录未完成，请回到终端查看提示。', 'fail']
  };
  function poll() {
    fetch(statusUrl, { cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        var entry = labels[data && data.status] || labels.pending;
        statusEl.textContent = entry[0];
        statusEl.className = entry[1];
        if (data && (data.status === 'pending' || data.status === 'scan')) {
          setTimeout(poll, 1200);
        }
      })
      .catch(function () {});
  }
  setTimeout(poll, 1200);
})();
</script>
</body>
</html>
`;
}

function startLocalQrServer(pngBytes: Buffer): Promise<LocalQrServer> {
  const token = randomBytes(16).toString('hex');
  const pagePath = `/${token}`;
  const imagePath = `${pagePath}/qr.png`;
  const statusPath = `${pagePath}/status`;
  let currentStatus: QrUiStatus = 'pending';

  return new Promise<LocalQrServer>((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === pagePath) {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff'
        });
        res.end(renderQrPage(token));
        return;
      }
      if (req.method === 'GET' && url.pathname === imagePath) {
        res.writeHead(200, {
          'Content-Type': 'image/png',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff'
        });
        res.end(pngBytes);
        return;
      }
      if (req.method === 'GET' && url.pathname === statusPath) {
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff'
        });
        res.end(JSON.stringify({ status: currentStatus }));
        return;
      }
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end('Not found');
    });

    server.on('error', (error) => {
      reject(new Error(`无法启动本地二维码页面: ${error.message}`, { cause: error }));
    });
    server.listen(0, '127.0.0.1', () => {
      const address = server.address() as AddressInfo | null;
      if (!address || typeof address === 'string') {
        server.close();
        reject(new Error('无法获取本地二维码页面地址'));
        return;
      }
      resolve({
        url: `http://127.0.0.1:${address.port}${pagePath}`,
        setStatus: (status) => { currentStatus = status; },
        close: () => {
          try {
            server.close();
            server.closeAllConnections?.();
          } catch {
            // Socket may already be closed.
          }
        }
      });
    });
  });
}

async function requestQrCode(
  cookieJar: Map<string, string>,
  fetchImpl: typeof fetch
): Promise<QrCodePayload> {
  const cookieHeader = formatCookieMap(cookieJar);
  let response: Response;
  try {
    response = await fetchImpl(QR_CODE_ENDPOINT, {
      method: 'POST',
      headers: {
        'User-Agent': UA,
        'Referer': PASSPORT_REFERER,
        'Origin': 'https://accounts.douban.com',
        ...(cookieHeader ? { Cookie: cookieHeader } : {})
      }
    });
  } catch (error) {
    throw new Error(`无法获取豆瓣登录二维码：${error instanceof Error ? error.message : String(error)}`, { cause: error });
  }

  collectResponseCookies(response.headers, cookieJar);
  const parsed = parseJsonObject(await response.text());
  const payload = asObject(parsed?.payload);
  const code = typeof payload?.code === 'string' ? payload.code.trim() : '';
  const rawImg = typeof payload?.img === 'string' ? payload.img.trim() : '';
  if (parsed?.status !== 'success' || !code || !rawImg) {
    throw new Error(`豆瓣二维码登录接口返回异常（HTTP ${response.status}），请稍后重试`);
  }
  return { code, imageUrl: validateQrImageUrl(rawImg) };
}

async function fetchQrImage(imageUrl: string, fetchImpl: typeof fetch): Promise<Buffer> {
  let response: Response;
  try {
    response = await fetchImpl(imageUrl, {
      method: 'GET',
      headers: {
        'User-Agent': UA,
        'Referer': 'https://accounts.douban.com/'
      }
    });
  } catch (error) {
    throw new Error(`无法下载豆瓣登录二维码图片：${error instanceof Error ? error.message : String(error)}`, { cause: error });
  }

  if (!response.ok) {
    throw new Error(`下载豆瓣登录二维码图片失败（HTTP ${response.status}）`);
  }
  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length === 0) {
    throw new Error('豆瓣登录二维码图片为空');
  }
  return bytes;
}

async function pollQrStatus(
  code: string,
  cookieJar: Map<string, string>,
  fetchImpl: typeof fetch
): Promise<string> {
  const url = `${QR_STATUS_ENDPOINT}?${new URLSearchParams({ code }).toString()}`;
  const cookieHeader = formatCookieMap(cookieJar);
  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: 'GET',
      headers: {
        'User-Agent': UA,
        'Referer': PASSPORT_REFERER,
        ...(cookieHeader ? { Cookie: cookieHeader } : {})
      }
    });
  } catch (error) {
    throw new Error(`轮询豆瓣扫码状态失败：${error instanceof Error ? error.message : String(error)}`, { cause: error });
  }

  collectResponseCookies(response.headers, cookieJar);
  const parsed = parseJsonObject(await response.text());
  const payload = asObject(parsed?.payload);
  const loginStatus = typeof payload?.login_status === 'string' ? payload.login_status.trim() : '';
  if (parsed?.status !== 'success' || !loginStatus) {
    throw new Error(`豆瓣扫码状态返回异常（HTTP ${response.status}），请稍后重试`);
  }
  return loginStatus;
}

/**
 * Log in via Douban App QR scan. Serves the QR PNG on a one-use localhost page
 * so the user needs neither macOS Keychain access nor browser cookie extraction.
 */
export async function loginWithQr(options: QrLoginOptions = {}): Promise<VerifiedAuthSession> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_QR_TIMEOUT_MS;
  const pollIntervalMs = options.pollIntervalMs ?? DEFAULT_QR_POLL_MS;
  const open = options.openUrl ?? openUrlInBrowser;
  const log = options.log ?? ((line: string) => stderr.write(`${line}\n`));
  const sleep = options.sleep ?? defaultSleep;

  const cookieJar = new Map<string, string>();
  const { code, imageUrl } = await requestQrCode(cookieJar, fetchImpl);
  const pngBytes = await fetchQrImage(imageUrl, fetchImpl);
  const localServer = await startLocalQrServer(pngBytes);

  try {
    log(`请在浏览器打开的页面中用豆瓣 App 扫码登录（最长等待 ${Math.round(timeoutMs / 1000)} 秒）: ${localServer.url}`);
    open(localServer.url, options.browser);

    const deadline = Date.now() + timeoutMs;
    let announcedScan = false;
    for (;;) {
      const loginStatus = await pollQrStatus(code, cookieJar, fetchImpl);
      if (loginStatus === 'login') {
        localServer.setStatus('login');
        const cookies = authCookiesFromMap(cookieJar);
        if (!cookies) {
          localServer.setStatus('error');
          throw new Error('豆瓣扫码登录成功但未返回 dbcl2 会话，请稍后重试');
        }
        const session = createSession(cookies.dbcl2, cookies.ck, 'QR login');
        const verified = await selectVerifiedSession([session]);
        saveAuthCache(verified);
        return verified;
      }
      if (loginStatus === 'scan') {
        localServer.setStatus('scan');
        if (!announcedScan) {
          announcedScan = true;
          log('已扫码，请在豆瓣 App 上确认登录...');
        }
      } else if (loginStatus === 'invalid') {
        localServer.setStatus('invalid');
        throw new Error('登录二维码已过期，请重新运行 douban login --qr');
      } else if (loginStatus === 'cancel') {
        localServer.setStatus('cancel');
        throw new Error('已在手机端取消扫码登录');
      }

      if (Date.now() >= deadline) {
        localServer.setStatus('error');
        throw new Error('等待扫码登录超时，请重新运行 douban login --qr');
      }
      await sleep(Math.min(pollIntervalMs, Math.max(0, deadline - Date.now())));
    }
  } finally {
    localServer.close();
  }
}
