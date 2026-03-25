import crypto from 'node:crypto';

export function base64Url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function sha256Base64Url(input) {
  return crypto
    .createHash('sha256')
    .update(input)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function splitPemChain(fullchainPem) {
  const matches = fullchainPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];

  if (matches.length === 0) {
    throw new Error('No PEM certificates were found in the ACME response.');
  }

  return {
    cert: matches[0],
    cabundle: matches.slice(1).join('\n') || ''
  };
}

export function appendPemChain(basePem, extraPem) {
  return [basePem, extraPem]
    .filter(Boolean)
    .map((value) => value.trim())
    .filter(Boolean)
    .join('\n');
}

function normalizeDomain(value) {
  return String(value || '')
    .trim()
    .replace(/\.$/, '')
    .toLowerCase();
}

export function normalizeDomainList(value) {
  const values = Array.isArray(value) ? value : String(value || '').split(',');
  const seen = new Set();

  return values
    .map((item) => normalizeDomain(item))
    .filter(Boolean)
    .filter((item) => {
      if (seen.has(item)) {
        return false;
      }

      seen.add(item);
      return true;
    });
}
