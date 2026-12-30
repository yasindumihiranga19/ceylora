import type { Terminal } from '../cli/terminal.js';
import { purgeExpiredAuditLogs } from './retention.flow.js';
import type { RetentionService } from './retention.service.js';

describe('audit:purge command', () => {
  const cutoff = new Date('2026-06-30T10:00:00.000Z');
  const service = {
    assertDatabase: vi.fn(),
    preview: vi.fn(),
    purge: vi.fn(),
  };
  let output: string;

  const run = (answer: string) => {
    output = '';
    const terminal: Terminal = {
      write: (line) => void (output += `${line}\n`),
      ask: () => Promise.resolve(answer),
      askHidden: () => Promise.reject(new Error('unexpected')),
      clear: () => undefined,
    };
    return purgeExpiredAuditLogs(
      terminal,
      service as unknown as RetentionService,
      'some_db',
    );
  };

  beforeEach(() => {
    vi.resetAllMocks();
    service.preview.mockResolvedValue({ cutoff, expired: 42 });
    service.purge.mockResolvedValue(42);
  });

  it('deletes only after the exact number is typed', async () => {
    await run('42');

    expect(service.assertDatabase).toHaveBeenCalledWith('some_db');
    expect(service.purge).toHaveBeenCalledExactlyOnceWith(cutoff);
    expect(output).toContain('Back up the database first');
    expect(output).toContain('Deleted 42 records.');
  });

  it.each(['', 'yes', '41'])('deletes nothing on %j', async (answer) => {
    await expect(run(answer)).rejects.toThrow('Nothing was deleted');
    expect(service.purge).not.toHaveBeenCalled();
  });

  it('stops if nothing is old enough', async () => {
    service.preview.mockResolvedValue({ cutoff, expired: 0 });
    await run('0');

    expect(output).toContain('nothing to delete');
    expect(service.purge).not.toHaveBeenCalled();
  });

  it('stops on the wrong database', async () => {
    service.assertDatabase.mockRejectedValue(new Error('wrong database'));

    await expect(run('42')).rejects.toThrow('wrong database');
    expect(service.preview).not.toHaveBeenCalled();
  });
});
