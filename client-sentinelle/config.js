const DEFAULT_API_BASE_URL = 'https://api.bastionzero.org/api/v1';

function normalizeApiBaseUrl(value) {
  const candidate = (value || DEFAULT_API_BASE_URL).trim().replace(/\/+$/, '');
  const parsed = new URL(candidate);
  const isLocal = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);

  if (parsed.protocol !== 'https:' && !(isLocal && parsed.protocol === 'http:')) {
    throw new Error('L API doit utiliser HTTPS, sauf pour un serveur local.');
  }

  return candidate;
}

globalThis.BastionConfig = {
  DEFAULT_API_BASE_URL,
  normalizeApiBaseUrl
};
