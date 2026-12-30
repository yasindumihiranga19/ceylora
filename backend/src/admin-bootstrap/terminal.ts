import { createInterface, type Interface } from 'node:readline/promises';
import { type Readable, Writable } from 'node:stream';

/** What the command needs from a terminal. */
export interface Terminal {
  write(line: string): void;
  ask(question: string): Promise<string>;
  /** Shows nothing of what is typed. */
  askHidden(question: string): Promise<string>;
  /** Clears the screen and its scrollback, where secrets were shown. */
  clear(): void;
}

/** The operator pressed Ctrl+C or closed the input. */
export class CancelledError extends Error {}

export class NodeTerminal implements Terminal {
  private muted = false;
  private readonly closed = new AbortController();
  private readonly readline: Interface;

  constructor(
    private readonly input: Readable,
    private readonly output: NodeJS.WritableStream,
  ) {
    this.readline = createInterface({
      input,
      output: new Writable({
        write: (chunk: Buffer, _encoding, done) => {
          if (!this.muted) output.write(chunk);
          done();
        },
      }),
      terminal: true,
      // Otherwise the up arrow would bring back a typed password.
      historySize: 0,
    });
    this.readline.once('close', () => this.closed.abort());
  }

  write(line: string): void {
    this.output.write(`${line}\n`);
  }

  async ask(question: string): Promise<string> {
    try {
      return await this.readline.question(question, {
        signal: this.closed.signal,
      });
    } catch (error) {
      if (this.closed.signal.aborted) throw new CancelledError();
      throw error;
    }
  }

  async askHidden(question: string): Promise<string> {
    this.output.write(question);
    this.muted = true;
    try {
      return await this.ask('');
    } finally {
      this.muted = false;
      this.output.write('\n');
    }
  }

  clear(): void {
    this.output.write('\x1b[2J\x1b[3J\x1b[H');
  }

  close(): void {
    this.readline.close();
    // After Ctrl+C the input stays open, which would keep the process alive.
    this.input.destroy();
  }
}
