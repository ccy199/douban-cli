// Public entry point of the auth module.
export type { AuthSession, VerifiedAuthSession, ParsedAuthCookies } from './cookies.js';
export { parseCookieHeader, parseNetscapeCookies } from './cookies.js';
export { clearAuthCache } from './cache.js';
export type { BrowserName, BrowserCookieTarget, LoginOptions, BrowserCookieReader } from './browser-cookies.js';
export { resolveBrowserCookieTarget, storedDoubanLoginStamp } from './browser-cookies.js';
export { browserFromSystemIdentifier, detectDefaultBrowser, openUrlInBrowser, resolveLoginLaunchCommand, resolveUrlLaunchCommand } from './browser-open.js';
export { detectAuthSession, getOptionalSessionCookies, ensureAuth } from './session.js';
export type { CookieInputStream } from './login.js';
export { loginFromCookieStdin, loginFromCookieFile, assertInteractiveLogin, loginFromBrowserCookies, loginWithBrowser } from './login.js';
export type { CaptchaBridgeOptions, CaptchaChallenge, CaptchaSolution } from './captcha-bridge.js';
export { DEFAULT_CAPTCHA_TIMEOUT_MS, solveCaptchaInBrowser, validateCaptchaChallenge } from './captcha-bridge.js';
export type { PasswordInputStream, PasswordLoginInput, PasswordLoginOptions } from './password-login.js';
export { PASSWORD_LOGIN_ENDPOINT, loginWithPassword, readPasswordFromStdin } from './password-login.js';
export type { QrLoginOptions } from './qr-login.js';
export { DEFAULT_QR_POLL_MS, DEFAULT_QR_TIMEOUT_MS, QR_CODE_ENDPOINT, QR_STATUS_ENDPOINT, loginWithQr, validateQrImageUrl } from './qr-login.js';
