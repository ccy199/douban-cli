// Show Douban's login captcha (Tencent TCaptcha) in a local page and collect the ticket.
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { stderr } from 'node:process';
import { openUrlInBrowser } from './browser-open.js';
import type { BrowserName } from './browser-cookies.js';

export interface CaptchaChallenge {
  tcAppId: string;
  touchCapUrl: string;
}

export interface CaptchaSolution {
  ticket: string;
  randstr: string;
}

export interface CaptchaBridgeOptions {
  /** How long to wait for the user to finish the captcha (default 3 minutes). */
  timeoutMs?: number;
  /** Browser to open the local page in; defaults to the system browser. */
  browser?: BrowserName;
  /** Override for tests; never used for untrusted pages. */
  openUrl?: (url: string, browser?: BrowserName) => void;
  /** Progress messages go to stderr so stdout stays machine-readable. */
  log?: (line: string) => void;
}

export const DEFAULT_CAPTCHA_TIMEOUT_MS = 180_000;
// Mirrors the login page's check before loading the captcha script.
const CAPTCHA_SCRIPT_PATTERN = /^https:\/\/([\w-]+\.)+(qq|tencent|qcloud)\.com(\/|$)/i;
const TC_APP_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_RESULT_BYTES = 8 * 1024;

/** Reject captcha parameters that could make the local page load or post elsewhere. */
export function validateCaptchaChallenge(challenge: CaptchaChallenge): CaptchaChallenge {
  const tcAppId = challenge.tcAppId.trim();
  const touchCapUrl = challenge.touchCapUrl.trim();
  if (!TC_APP_ID_PATTERN.test(tcAppId)) {
    throw new Error('豆瓣返回的验证码 app id 无效');
  }
  if (!CAPTCHA_SCRIPT_PATTERN.test(touchCapUrl)) {
    throw new Error('豆瓣返回的验证码脚本地址不在腾讯域名下，已阻止打开');
  }
  return { tcAppId, touchCapUrl };
}

function renderCaptchaPage(token: string, challenge: CaptchaChallenge): string {
  const config = JSON.stringify({
    tcAppId: challenge.tcAppId,
    scriptUrl: challenge.touchCapUrl,
    resultUrl: `/${token}/result`
  }).replace(/</g, '\\u003c');

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>豆瓣登录 · 安全验证</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif; background: #f6f7f9; color: #1f2328; display: flex; min-height: 100vh; margin: 0; align-items: center; justify-content: center; }
  main { background: #fff; border-radius: 12px; box-shadow: 0 8px 30px rgba(0, 0, 0, .08); padding: 28px 32px; max-width: 520px; margin: 16px; }
  h1 { font-size: 18px; margin: 0 0 8px; }
  p { margin: 8px 0; color: #57606a; line-height: 1.6; }
  #status { font-weight: 600; color: #1f2328; }
  #status.ok { color: #1a7f37; }
  #status.fail { color: #cf222e; }
</style>
</head>
<body>
<main>
  <h1>豆瓣登录安全验证</h1>
  <p>请在下方完成腾讯验证码。验证通过后本页面会自动通知终端继续登录，完成后可关闭本页。</p>
  <p id="status">正在加载验证码…</p>
</main>
<script>
(function () {
  var config = ${config};
  var status = document.getElementById('status');
  function setStatus(text, cls) {
    status.textContent = text;
    status.className = cls || '';
  }
  function report(result) {
    fetch(config.resultUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(result)
    }).catch(function () {});
  }
  var script = document.createElement('script');
  script.src = config.scriptUrl;
  script.onload = function () {
    if (typeof window.TencentCaptcha !== 'function') {
      setStatus('验证码组件加载失败，请回到终端重试。', 'fail');
      report({ ret: -1 });
      return;
    }
    var captcha = new window.TencentCaptcha(config.tcAppId, function (res) {
      var ret = res && typeof res.ret === 'number' ? res.ret : -1;
      if (ret === 0) {
        setStatus('验证通过，终端将继续登录；此页面可以关闭。', 'ok');
      } else {
        setStatus('验证未完成或已取消，请回到终端重新登录。', 'fail');
      }
      report({ ret: ret, ticket: res && res.ticket, randstr: res && res.randstr });
    });
    setStatus('请完成腾讯验证码。');
    captcha.show();
  };
  script.onerror = function () {
    setStatus('验证码组件加载失败，请检查网络后回到终端重试。', 'fail');
    report({ ret: -1 });
  };
  document.head.appendChild(script);
})();
</script>
</body>
</html>
`;
}

function sendJson(res: http.ServerResponse, status: number, body: string): void {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(body);
}

/**
 * Serve a one-use localhost page that runs Douban's captcha and resolves with
 * the ticket/randstr the login request needs. The page carries no credentials.
 */
export function solveCaptchaInBrowser(
  challengeInput: CaptchaChallenge,
  options: CaptchaBridgeOptions = {}
): Promise<CaptchaSolution> {
  const challenge = validateCaptchaChallenge(challengeInput);
  const token = randomBytes(16).toString('hex');
  const pagePath = `/${token}`;
  const resultPath = `${pagePath}/result`;
  const timeoutMs = options.timeoutMs ?? DEFAULT_CAPTCHA_TIMEOUT_MS;
  const log = options.log ?? ((line: string) => stderr.write(`${line}\n`));
  const open = options.openUrl ?? openUrlInBrowser;

  return new Promise<CaptchaSolution>((resolve, reject) => {
    let settled = false;

    const finish = (action: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        server.close();
        server.closeAllConnections?.();
      } catch {
        // The socket may already be gone; the promise outcome still stands.
      }
      action();
    };

    const timer = setTimeout(() => {
      finish(() => reject(new Error('等待验证码超时，登录已取消')));
    }, timeoutMs);

    const server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === pagePath) {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff'
        });
        res.end(renderCaptchaPage(token, challenge));
        return;
      }

      if (req.method === 'POST' && url.pathname === resultPath) {
        const chunks: Buffer[] = [];
        let total = 0;
        req.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > MAX_RESULT_BYTES) {
            req.destroy();
            return;
          }
          chunks.push(chunk);
        });
        req.on('end', () => {
          let payload: Record<string, unknown>;
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('invalid');
            payload = parsed as Record<string, unknown>;
          } catch {
            sendJson(res, 400, '{"ok":false}');
            return;
          }

          const ret = typeof payload.ret === 'number' ? payload.ret : -1;
          const ticket = typeof payload.ticket === 'string' ? payload.ticket.trim() : '';
          const randstr = typeof payload.randstr === 'string' ? payload.randstr.trim() : '';
          if (ret === 0 && ticket && randstr) {
            sendJson(res, 200, '{"ok":true}');
            finish(() => resolve({ ticket, randstr }));
            return;
          }

          sendJson(res, 200, '{"ok":false}');
          finish(() => reject(new Error(
            ret === 0 ? '验证码结果无效，登录已中止' : '验证码未通过或已取消，登录已中止'
          )));
        });
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end('Not found');
    });

    server.on('error', (error) => {
      finish(() => reject(new Error(`无法启动本地验证码页面: ${error.message}`, { cause: error })));
    });
    server.listen(0, '127.0.0.1', () => {
      const address = server.address() as AddressInfo | null;
      if (!address || typeof address === 'string') {
        finish(() => reject(new Error('无法获取本地验证码页面地址')));
        return;
      }
      const pageUrl = `http://127.0.0.1:${address.port}${pagePath}`;
      log(`请在浏览器中完成豆瓣登录的腾讯验证码（最长等待 ${Math.round(timeoutMs / 1000)} 秒）...`);
      try {
        open(pageUrl, options.browser);
      } catch (error) {
        finish(() => reject(error instanceof Error ? error : new Error(String(error))));
      }
    });
  });
}
