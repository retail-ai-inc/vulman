// Run every module, or one module: node tests/ui/run.cjs network-map
// Explicit filenames keep discovery consistent across platforms and Node versions.
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

const directory = path.resolve(__dirname, process.argv[2] || '.');
if (directory !== __dirname && !directory.startsWith(__dirname + path.sep)) {
  throw new Error('Choose a module inside tests/ui');
}
const files = fs.readdirSync(directory, {recursive:true, withFileTypes:true})
  .filter(entry => entry.isFile() && /^test-.*\.cjs$/.test(entry.name))
  .map(entry => path.join(entry.parentPath, entry.name)).sort();
if (!files.length) throw new Error('No UI test suites found');

const result = spawnSync(process.execPath, ['--test', ...files], {stdio:'inherit'});
if (result.error) throw result.error;
process.exit(result.status ?? 1);
