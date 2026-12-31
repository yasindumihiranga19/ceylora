import { randomUUID } from 'node:crypto';
import { Prisma } from '../../src/generated/prisma/client.js';

/*
 * A small stand-in for PrismaService: honours select, relation filters,
 * defaults, unique indexes and rollback for the models listed below, and
 * throws on anything else. Transactions run one at a time, so it cannot prove
 * anything about real row locks: the e2e tests do that.
 */

export type Row = Record<string, any>;
interface Relation {
  model: string;
  many?: boolean;
  /** [this model's field, the other model's field] */
  on: [string, string];
}
interface Model {
  key: string[];
  unique?: { fields: string[]; where?: (row: Row) => boolean }[];
  defaults?: () => Row;
  relations?: Record<string, Relation>;
}

const id = () => ({ id: randomUUID(), createdAt: new Date() });
const ofUser: Relation = { model: 'user', on: ['userId', 'id'] };

const MODELS: Record<string, Model> = {
  user: {
    key: ['id'],
    unique: [{ fields: ['email'] }],
    defaults: () => ({ ...id(), isActive: true, isEmailVerified: false }),
    relations: {
      roles: { model: 'userRole', many: true, on: ['id', 'userId'] },
      accounts: { model: 'authAccount', many: true, on: ['id', 'userId'] },
      sessions: { model: 'session', many: true, on: ['id', 'userId'] },
      adminMfa: { model: 'adminMfa', on: ['id', 'userId'] },
      adminRecoveryKey: { model: 'adminRecoveryKey', on: ['id', 'userId'] },
    },
  },
  role: { key: ['id'], unique: [{ fields: ['name'] }], defaults: id },
  userRole: {
    key: ['userId', 'roleId'],
    unique: [{ fields: ['userId'] }],
    relations: { role: { model: 'role', on: ['roleId', 'id'] } },
  },
  authAccount: {
    key: ['id'],
    unique: [{ fields: ['userId', 'provider'] }],
    defaults: id,
    relations: { user: ofUser },
  },
  session: { key: ['id'], defaults: id, relations: { user: ofUser } },
  adminSession: { key: ['sessionId'] },
  adminMfa: { key: ['userId'], defaults: () => ({ failedAttempts: 0 }) },
  mfaRecoveryCode: {
    key: ['id'],
    unique: [{ fields: ['codeHash'] }],
    defaults: id,
  },
  adminRecoveryKey: { key: ['userId'] },
  adminLoginChallenge: {
    key: ['id'],
    unique: [{ fields: ['tokenHash'] }],
    defaults: id,
    relations: { user: ofUser },
  },
  emailVerificationToken: {
    key: ['id'],
    defaults: id,
    relations: { user: ofUser },
  },
  passwordResetToken: {
    key: ['id'],
    unique: [{ fields: ['tokenHash'] }],
    defaults: id,
    relations: { user: ofUser },
  },
  adminInvitation: {
    key: ['id'],
    unique: [
      { fields: ['tokenHash'] },
      // The migration's partial unique index.
      { fields: ['email'], where: (row) => row.status === 'PENDING' },
    ],
    defaults: () => ({ ...id(), status: 'PENDING', updatedAt: new Date() }),
    relations: { invitedBy: { model: 'user', on: ['invitedById', 'id'] } },
  },
  auditLog: { key: ['id'], defaults: id },
  adminInvitationEnrollment: {
    key: ['invitationId'],
    relations: {
      invitation: { model: 'adminInvitation', on: ['invitationId', 'id'] },
    },
  },
};

const isPlain = (value: unknown): value is Row =>
  typeof value === 'object' &&
  value !== null &&
  !(value instanceof Date) &&
  !Array.isArray(value);
const comparable = (value: unknown) =>
  value instanceof Date ? value.getTime() : value;

export class InMemoryPrisma {
  readonly rows: Record<string, Row[]> = Object.fromEntries(
    Object.keys(MODELS).map((name) => [name, []]),
  );
  /** Set to make the next write to a model fail, as a lost database would. */
  failNextWrite?: string;
  private queue: Promise<unknown> = Promise.resolve();

  constructor() {
    for (const name of Object.keys(MODELS)) {
      (this as Row)[name] = this.delegate(name);
    }
  }

  $transaction<T>(run: (tx: this) => Promise<T>): Promise<T> {
    const result = this.queue.then(async () => {
      const before = structuredClone(this.rows);
      try {
        return await run(this);
      } catch (error) {
        Object.assign(this.rows, before);
        throw error;
      }
    });
    this.queue = result.catch(() => undefined);
    return result;
  }

  /** Only used for row locks, which transactions in turn make unnecessary. */
  $queryRaw(): Promise<unknown[]> {
    return Promise.resolve([]);
  }

  /** Adds a row directly, applying defaults and unique indexes. */
  insert(name: string, data: Row): Row {
    const row = { ...MODELS[name].defaults?.(), ...data };
    this.assertUnique(name, row);
    this.rows[name].push(row);
    return row;
  }

  private related(name: string, field: string, row: Row): Row[] {
    const relation = MODELS[name].relations?.[field];
    if (!relation) throw new Error(`Unknown relation ${name}.${field}`);
    const [mine, theirs] = relation.on;
    return this.rows[relation.model].filter((r) => r[theirs] === row[mine]);
  }

  private matches(name: string, row: Row, where: Row = {}): boolean {
    return Object.entries(where).every(([field, wanted]) => {
      if (wanted === undefined) return true;
      if (field === 'OR') {
        return (wanted as Row[]).some((w) => this.matches(name, row, w));
      }
      if (field === 'AND') {
        return (wanted as Row[]).every((w) => this.matches(name, row, w));
      }
      const relation = MODELS[name].relations?.[field];
      if (relation) {
        const condition = (relation.many ? wanted.some : wanted) as Row;
        return this.related(name, field, row).some((r) =>
          this.matches(relation.model, r, condition),
        );
      }
      if (isPlain(wanted) && 'path' in wanted) {
        const [key, ...deeper] = wanted.path as string[];
        if (deeper.length > 0) throw new Error('Unsupported: nested path');
        return (row[field] as Row)[key] === wanted.equals;
      }
      const value = comparable(row[field] ?? null) as any;
      if (!isPlain(wanted)) return value === comparable(wanted);
      return Object.entries(wanted).every(([operator, raw]) => {
        if (raw === undefined) return true;
        const operand = comparable(raw) as any;
        if (operator === 'not') return value !== operand;
        if (operator === 'mode') return true;
        if (value === null) return false;
        if (operator === 'in') return (raw as unknown[]).includes(value);
        // Always case-insensitive, with escaped LIKE wildcards.
        if (operator === 'contains') {
          const text = String(raw).replace(/\\(.)/g, '$1');
          return String(value).toLowerCase().includes(text.toLowerCase());
        }
        if (operator === 'lt') return value < operand;
        if (operator === 'lte') return value <= operand;
        if (operator === 'gt') return value > operand;
        if (operator === 'gte') return value >= operand;
        throw new Error(`Unsupported filter: ${operator}`);
      });
    });
  }

  private select(name: string, args: Row = {}): Row[] {
    let found = this.rows[name].filter((r) =>
      this.matches(name, r, args.where),
    );
    const orders = [args.orderBy ?? []].flat() as Row[];
    for (const order of orders.reverse()) {
      const [[field, direction]] = Object.entries(order);
      const sign = direction === 'desc' ? -1 : 1;
      found = found.toSorted((a, b) => {
        const [x, y] = [a[field], b[field]].map(comparable) as any[];
        return x === y ? 0 : x < y ? -sign : sign;
      });
    }
    const start = (args.skip as number | undefined) ?? 0;
    return found.slice(start, start + ((args.take as number) ?? Infinity));
  }

  private project(name: string, row: Row, select?: Row): Row {
    if (!select) return { ...row };
    const pick = ([field, wanted]: [string, any]): [string, unknown] => {
      if (field === '_count') {
        const counts = Object.entries(wanted.select as Row).map(
          ([many, args]) => {
            const { model } = MODELS[name].relations![many];
            const rows = this.related(name, many, row).filter((r) =>
              this.matches(model, r, args.where),
            );
            return [many, rows.length];
          },
        );
        return [field, Object.fromEntries(counts)];
      }
      const relation = MODELS[name].relations?.[field];
      if (!relation) return [field, row[field] ?? null];
      const mine = new Set(this.related(name, field, row));
      const rows = this.select(relation.model, {
        where: wanted.where,
        orderBy: wanted.orderBy,
      })
        .filter((r) => mine.has(r))
        .slice(0, wanted.take ?? Infinity)
        .map((r) => this.project(relation.model, r, wanted.select));
      return [field, relation.many ? rows : (rows[0] ?? null)];
    };
    return Object.fromEntries(
      Object.entries(select)
        .filter(([, wanted]) => wanted)
        .map(pick),
    );
  }

  private assertUnique(name: string, row: Row, self?: Row): void {
    const { key, unique = [] } = MODELS[name];
    for (const { fields, where } of [
      { fields: key, where: undefined },
      ...unique,
    ]) {
      if (where && !where(row)) continue;
      const clash = this.rows[name].some(
        (other) =>
          other !== self &&
          (!where || where(other)) &&
          fields.every((field) => other[field] === row[field]),
      );
      if (clash) {
        throw new Prisma.PrismaClientKnownRequestError('Unique constraint', {
          code: 'P2002',
          clientVersion: 'test',
        });
      }
    }
  }

  private delegate(name: string) {
    const write = async () => {
      await Promise.resolve();
      if (this.failNextWrite === name) {
        this.failNextWrite = undefined;
        throw new Error('Simulated database failure');
      }
    };
    const updateRows = (where: Row, data: Row): number => {
      const found = this.select(name, { where });
      for (const row of found) {
        const next = { ...row };
        for (const [field, value] of Object.entries(data)) {
          if (value === undefined) continue;
          next[field] = isPlain(value)
            ? row[field] + value.increment
            : (value as unknown);
        }
        this.assertUnique(name, next, row);
        Object.assign(row, next);
      }
      return found.length;
    };
    const delegate = {
      findFirst: async (args: Row) => {
        await Promise.resolve();
        const [row] = this.select(name, args);
        return row ? this.project(name, row, args.select) : null;
      },
      findUnique: (args: Row): Promise<Row | null> => delegate.findFirst(args),
      findUniqueOrThrow: async (args: Row) => {
        const row = await delegate.findFirst(args);
        if (!row) throw new Error('Not found');
        return row;
      },
      findMany: async (args: Row) => {
        await Promise.resolve();
        return this.select(name, args).map((row) =>
          this.project(name, row, args.select),
        );
      },
      count: async (args: Row) => {
        await Promise.resolve();
        return this.select(name, args).length;
      },
      create: async ({ data, select }: Row) => {
        await write();
        return this.project(name, this.insert(name, data), select);
      },
      createMany: async ({ data, skipDuplicates }: Row) => {
        await write();
        let count = 0;
        for (const row of data as Row[]) {
          try {
            this.insert(name, row);
            count++;
          } catch (error) {
            if (!skipDuplicates) throw error;
          }
        }
        return { count };
      },
      updateMany: async ({ where, data }: Row) => {
        await write();
        return { count: updateRows(where, data) };
      },
      update: async ({ where, data, select }: Row) => {
        await write();
        if (updateRows(where, data) !== 1) throw new Error('Not found');
        return delegate.findFirst({ where, select });
      },
      upsert: async ({ where, create, update, select }: Row) => {
        await write();
        if (updateRows(where, update) === 0) this.insert(name, create);
        return delegate.findFirst({ where, select });
      },
      deleteMany: async ({ where }: Row) => {
        await write();
        const doomed = new Set(this.select(name, { where }));
        this.rows[name] = this.rows[name].filter((r) => !doomed.has(r));
        return { count: doomed.size };
      },
    };
    return delegate;
  }
}
