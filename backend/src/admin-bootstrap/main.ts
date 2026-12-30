import { type DynamicModule, Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { NestFactory } from '@nestjs/core';
import { type Env, envSchema } from '../config/env.schema.js';
import {
  confirmDatabase,
  createFirstSeniorAdmin,
  databaseTarget,
} from './bootstrap.flow.js';
import { BootstrapModule } from './bootstrap.module.js';
import { BootstrapError, BootstrapService } from './bootstrap.service.js';
import { CancelledError, NodeTerminal } from './terminal.js';

/*
 * Creates the first Senior Admin: npm run admin:bootstrap
 * Interactive only, so no password or code can end up in a script, an
 * argument list or an environment variable.
 */

@Module({})
class CommandModule {}

const loadConfig = () =>
  ConfigModule.forRoot({ isGlobal: true, validationSchema: envSchema });

const createContext = (imports: NonNullable<DynamicModule['imports']>) =>
  NestFactory.createApplicationContext(
    { module: CommandModule, imports },
    { logger: false, abortOnError: false },
  );

async function readDatabaseUrl(): Promise<string> {
  try {
    const context = await createContext([loadConfig()]);
    return context
      .get<ConfigService<Env, true>>(ConfigService)
      .get('DATABASE_URL', { infer: true });
  } catch (error) {
    // Validation messages name the variable and the rule, not the value.
    throw new BootstrapError(
      `Invalid environment. ${error instanceof Error ? error.message : ''}`,
    );
  }
}

async function run(terminal: NodeTerminal): Promise<void> {
  const target = databaseTarget(await readDatabaseUrl());
  await confirmDatabase(terminal, target);

  const context = await createContext([loadConfig(), BootstrapModule]);
  try {
    await createFirstSeniorAdmin(
      terminal,
      context.get(BootstrapService),
      target.name,
    );
  } finally {
    await context.close();
  }
}

function explain(error: unknown): string {
  if (error instanceof CancelledError) return 'Cancelled.';
  if (error instanceof BootstrapError) return error.message;
  // Other messages can contain connection details.
  const { name, code } = error as { name?: string; code?: string };
  return `Unexpected error (${name ?? 'unknown'}, code ${code ?? 'none'}). Check that the database is running and its migrations are applied.`;
}

if (process.argv.length > 2) {
  console.error('This command takes no arguments: it asks for everything.');
  process.exitCode = 1;
} else if (!process.stdin.isTTY || !process.stdout.isTTY) {
  console.error('This command must be run in an interactive terminal.');
  process.exitCode = 1;
} else {
  const terminal = new NodeTerminal(process.stdin, process.stdout);
  try {
    await run(terminal);
  } catch (error) {
    console.error(`\nStopped: ${explain(error)}`);
    process.exitCode = 1;
  } finally {
    terminal.close();
  }
}
