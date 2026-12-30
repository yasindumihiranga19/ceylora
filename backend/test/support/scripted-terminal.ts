import { CancelledError, type Terminal } from '../../src/cli/terminal.js';

export const CANCEL = Symbol('Ctrl+C');

export const decodeBase32 = (text: string): Buffer => {
  const bits = Array.from(text.replace(/\s/g, ''))
    .map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c))
    .map((n) => n.toString(2).padStart(5, '0'))
    .join('');
  return Buffer.from(
    (bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)),
  );
};

export type Answer = string | typeof CANCEL | ((screen: string) => string);

/** Answers each question by its first word or so; lists are used in order. */
export class ScriptedTerminal implements Terminal {
  /** Everything ever shown, and what is on the screen now. */
  output = '';
  screen = '';
  readonly hidden: string[] = [];

  constructor(private readonly answers: Record<string, Answer | Answer[]>) {}

  write(line: string): void {
    this.output += `${line}\n`;
    this.screen += `${line}\n`;
  }
  clear(): void {
    this.screen = '';
  }
  async ask(question: string): Promise<string> {
    await Promise.resolve();
    this.write(question);
    const key = Object.keys(this.answers).find((k) => question.includes(k));
    if (!key) throw new Error(`Unexpected question: ${question}`);
    const scripted = this.answers[key];
    const answer = Array.isArray(scripted) ? scripted.shift() : scripted;
    if (answer === undefined) throw new Error(`No answer left: ${question}`);
    if (answer === CANCEL) throw new CancelledError();
    return typeof answer === 'function' ? answer(this.screen) : answer;
  }
  askHidden(question: string): Promise<string> {
    this.hidden.push(question);
    return this.ask(question);
  }
}
