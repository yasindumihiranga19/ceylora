import {
  type DynamicModule,
  type INestApplicationContext,
  Module,
  type Type,
} from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { NestFactory } from '@nestjs/core';
import { type Env, envSchema } from '../config/env.schema.js';
import { CommandError, confirmDatabase, databaseTarget } from './command.js';
import { CancelledError, NodeTerminal, type Terminal } from './terminal.js';

export interface Command {
  title: string;
  /** Only what the command needs: never AppModule. */
  module: Type;
  run(
    terminal: Terminal,
    context: INestApplicationContext,
    databaseName: string,
  ): Promise<void>;
}

@Module({})
class CommandModule {}

const loadConfig = () =>
  ConfigModule.forRoot({ isGlobal: true, validationSchema: envSchema });

const createContext = (imports: NonNullable<DynamicModule['imports']>) =>
  NestFactory.createApplicationContext(
    { module: CommandModule, imports },
    { logger: false, abortOnError: false },
  );

/**
 * Runs an operator's command. Interactive only and without arguments, so
 * nothing can be scheduled by accident and no secret can end up in a script,
 * an argument list or an environment variable.
 */
export async function runCommand(command: Command): Promise<void> {
  if (process.argv.length > 2) {
    console.error('This command takes no arguments: it asks for everything.');
    process.exitCode = 1;
    return;
  }
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    console.error('This command must be run in an interactive terminal.');
    process.exitCode = 1;
    return;
  }
  const terminal = new NodeTerminal(process.stdin, process.stdout);
  try {
    await execute(command, terminal);
  } catch (error) {
    console.error(`\nStopped: ${explain(error)}`);
    process.exitCode = 1;
  } finally {
    terminal.close();
  }
}

async function execute(command: Command, terminal: Terminal): Promise<void> {
  const target = databaseTarget(await readDatabaseUrl());
  await confirmDatabase(terminal, command.title, target);

  const context = await createContext([loadConfig(), command.module]);
  try {
    await command.run(terminal, context, target.name);
  } finally {
    await context.close();
  }
}

async function readDatabaseUrl(): Promise<string> {
  try {
    const context = await createContext([loadConfig()]);
    return context
      .get<ConfigService<Env, true>>(ConfigService)
      .get('DATABASE_URL', { infer: true });
  } catch (error) {
    // Validation messages name the variable and the rule, not the value.
    throw new CommandError(
      `Invalid environment. ${error instanceof Error ? error.message : ''}`,
    );
  }
}

function explain(error: unknown): string {
  if (error instanceof CancelledError) return 'Cancelled.';
  if (error instanceof CommandError) return error.message;
  // Other messages can contain connection details.
  const { name, code } = error as { name?: string; code?: string };
  return `Unexpected error (${name ?? 'unknown'}, code ${code ?? 'none'}). Check that the database is running and its migrations are applied.`;
}
