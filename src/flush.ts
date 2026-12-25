/**
 * `process.exit` drops what stdout has not written yet: into a pipe (`peep check -j | jq`)
 * macOS cut the JSON at 64 KiB. Wait until stdout has taken everything, then exit.
 */
export async function exitAfterFlush(code: number): Promise<void> {
  while (process.stdout.writableLength > 0 && !process.stdout.destroyed) {
    await new Promise((r) => setTimeout(r, 5));
  }
  process.exit(code);
}
