import { readFile } from 'node:fs/promises';

const files = ['background.js', 'config.js', 'content.js', 'options.js', 'popup.js'];
const forbidden = [/\bdebugger\b/, /http:\/\/(?!localhost|127\.0\.0\.1|\[::1\])/];
const errors = [];

for (const file of files) {
  const source = await readFile(file, 'utf8');
  for (const pattern of forbidden) {
    if (pattern.test(source)) errors.push(`${file}: motif interdit ${pattern}`);
  }
}

if (errors.length) {
  console.error(errors.join('\n'));
  process.exit(1);
}

console.log('Lint extension termine.');
