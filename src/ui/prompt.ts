import readline from 'node:readline/promises';
import { stdin, stderr } from 'node:process';

/** Whether someone can answer a prompt: both stdin and stdout are terminals. */
export function canPrompt(): boolean {
  return Boolean(stdin.isTTY && process.stdout.isTTY);
}

/** Ask on stderr so stdout keeps only results; returns the trimmed answer. */
export async function ask(question: string): Promise<string> {
  const rl = readline.createInterface({ input: stdin, output: stderr });
  try {
    return (await rl.question(question)).trim();
  } finally {
    rl.close();
  }
}

/** Read a secret in a terminal without echoing it; each typed character shows as '*'. */
export async function askHidden(question: string): Promise<string> {
  if (!canPrompt()) {
    throw new Error('需要交互式终端才能隐藏输入密码；非交互场景请通过 --password-stdin 传入');
  }

  stderr.write(question);
  return new Promise<string>((resolve, reject) => {
    const wasRaw = stdin.isRaw;
    let value = '';
    let escape = 0;

    const cleanup = () => {
      stdin.removeListener('data', onData);
      stdin.setRawMode(Boolean(wasRaw));
      stdin.pause();
    };

    const onData = (chunk: Buffer | string) => {
      const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      for (const character of text) {
        if (escape === 1) {
          escape = character === '[' ? 2 : 0;
          continue;
        }
        if (escape === 2) {
          const code = character.codePointAt(0) ?? 0;
          if (code >= 0x40 && code <= 0x7e) escape = 0;
          continue;
        }
        if (character === '\u001b') {
          escape = 1;
          continue;
        }
        if (character === '\r' || character === '\n') {
          cleanup();
          stderr.write('\n');
          resolve(value);
          return;
        }
        if (character === '\u0003') {
          cleanup();
          stderr.write('\n');
          reject(new Error('已取消密码输入'));
          return;
        }
        if (character === '\u007f' || character === '\b') {
          if (value.length > 0) {
            value = value.slice(0, -1);
            stderr.write('\b \b');
          }
          continue;
        }
        if ((character.codePointAt(0) ?? 0) < 0x20) continue;
        value += character;
        stderr.write('*');
      }
    };

    stdin.setRawMode(true);
    stdin.resume();
    stdin.on('data', onData);
  });
}
