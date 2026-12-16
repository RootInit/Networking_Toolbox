// The one way a test makes a scratch directory: each is removed when the test process exits, pass or
// fail, so the generator's fleets (tens of MB each) cannot pile up under the system temp folder.
// temp-dir.test.mjs refuses a bare mkdtempSync anywhere else in test/.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const made = new Set();

export function removeTempDirs() {
    for (const dir of made) fs.rmSync(dir, { recursive: true, force: true });
    made.clear();
}

export function makeTempDir(prefix) {
    if (made.size === 0) process.once('exit', removeTempDirs);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    made.add(dir);
    return dir;
}
