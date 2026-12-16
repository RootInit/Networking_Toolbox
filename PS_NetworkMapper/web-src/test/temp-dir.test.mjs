import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));

// Generated fleets are tens of MB each; tests that left them behind once filled the disk.
test('no test makes a temp directory except through makeTempDir, which removes it', () => {
    const offenders = fs.readdirSync(HERE)
        .filter(f => f.endsWith('.mjs') && f !== 'temp-dir.mjs')
        .filter(f => /\bmkdtemp(Sync)?\s*\(|\btmpdir\s*\(/.test(fs.readFileSync(path.join(HERE, f), 'utf8')));
    assert.deepEqual(offenders, [], 'use makeTempDir() from ./temp-dir.mjs');
});

test('makeTempDir directories are gone once the process exits, even after a failure', () => {
    const helper = new URL('./temp-dir.mjs', import.meta.url).href;
    for (const exit of ['', 'process.exitCode = 1;', 'throw new Error("failing test");']) {
        const script = `import { makeTempDir } from ${JSON.stringify(helper)}; import fs from 'node:fs';
            const a = makeTempDir('pnm_guard_'), b = makeTempDir('pnm_guard_');
            fs.writeFileSync(a + '/x.json', '{}'); fs.mkdirSync(b + '/sub'); console.log(a); console.log(b); ${exit}`;
        const res = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8' });
        const dirs = res.stdout.trim().split('\n');
        assert.equal(dirs.length, 2, res.stderr);
        for (const dir of dirs) assert.equal(fs.existsSync(dir), false, `${dir} left behind (${exit || 'clean exit'})`);
    }
});
