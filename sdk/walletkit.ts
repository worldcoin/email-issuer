/// <reference lib="dom.asynciterable" />
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import { Readable } from "node:stream";
import type { WorldIdAuthenticator } from "./client";

const project = resolve(import.meta.dir, "..");

/** One user-initiated CLI sign-in. The native process alone reads the test seed and holds the factors. */
export class WalletKitAuthenticator implements WorldIdAuthenticator {
  private readonly child;
  private readonly lines;

  constructor(account: { seedFile: string } | { stagingFixture: true }) {
    const source = "seedFile" in account ? resolve(account.seedFile) : "--staging-fixture";
    this.child = Bun.spawn([resolve(project, "demo/walletkit/target/debug/email-walletkit"), source], {
      cwd: project,
      env: {},
      stdin: "pipe",
      stdout: "pipe",
      stderr: "inherit",
    });
    this.lines = createInterface({ input: Readable.from(this.child.stdout) })[Symbol.asyncIterator]();
  }

  async subject(schema: number) {
    if (!Number.isSafeInteger(schema) || schema < 0) throw new Error("Invalid schema.");
    return this.request({ method: "Subject", schema });
  }

  async ownershipProof({ subject, nonce, context }: { subject: string; nonce: string; context: string }) {
    return this.request({ method: "Prove", subject, nonce, context });
  }

  private async request(message: object): Promise<string> {
    this.child.stdin.write(JSON.stringify(message) + "\n");
    await this.child.stdin.flush();
    const line = await this.lines.next();
    if (line.done || !line.value) throw new Error("WalletKit staging request failed.");
    return line.value;
  }

  async close() {
    this.child.stdin.end();
    await this.child.exited;
  }
}
