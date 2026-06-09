import { access, readFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { execFileSync } from 'node:child_process';

const manifest = JSON.parse(await readFile('manifest.json', 'utf8'));
const files = new Set([
  manifest.background.service_worker,
  manifest.action.default_popup,
  manifest.options_page,
  ...Object.values(manifest.icons),
  ...Object.values(manifest.action.default_icon),
  ...manifest.content_scripts.flatMap((script) => script.js)
]);

for (const file of files) {
  await access(file, constants.R_OK);
}

for (const file of ['background.js', 'config.js', 'content.js', 'options.js', 'popup.js']) {
  execFileSync(process.execPath, ['--check', file], { stdio: 'inherit' });
}

console.log(`Extension valide: ${files.size} fichiers declares verifies.`);
