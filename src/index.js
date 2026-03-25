#!/usr/bin/env node

import { Resolver, resolve4, resolve6, resolveNs } from 'node:dns/promises';
import path from 'node:path';
import prompts from 'prompts';
import pc from 'picocolors';
import { getAccountsFilePath, loadAccounts, saveAccounts, upsertAccount } from './accounts.js';
import { CpanelClient } from './cpanel.js';
import { issueCertificate } from './acme.js';
import { appendPemChain, normalizeDomainList, splitPemChain } from './utils.js';

const LETS_ENCRYPT_ROOT_URLS = {
  production: 'https://letsencrypt.org/certs/isrgrootx1.pem'
};
const PUBLIC_DNS_RESOLVERS = [
  '1.1.1.1',
  '8.8.8.8',
  '9.9.9.9'
];

function banner() {
  console.log(pc.bold(pc.cyan('cPanel ACME SSL Installer')));
  console.log(pc.dim('Issue a Let\'s Encrypt certificate and install it into shared hosting.'));
  console.log('');
}

function isWildcardDomain(domain) {
  return domain.startsWith('*.');
}

function findInstallTarget(domains) {
  return domains.find((domain) => !isWildcardDomain(domain)) || domains[0].replace(/^\*\./, '');
}

function buildWildcardDomains(baseDomain) {
  const normalizedBase = baseDomain.replace(/^\*\./, '').trim();
  return normalizeDomainList(`${normalizedBase},*.${normalizedBase}`);
}

function normalizeDnsIdentifier(identifierValue) {
  return identifierValue.replace(/^\*\./, '');
}

function getDnsChallengeRecord(identifierValue) {
  return `_acme-challenge.${normalizeDnsIdentifier(identifierValue)}`;
}

function resolveDnsZone(hostname, zones) {
  const normalizedHostname = normalizeDnsIdentifier(hostname).toLowerCase();

  return [...zones]
    .sort((a, b) => b.length - a.length)
    .find((zone) => {
      const normalizedZone = zone.toLowerCase();
      return normalizedHostname === normalizedZone || normalizedHostname.endsWith(`.${normalizedZone}`);
    }) || null;
}

function buildRelativeRecordName(fqdn, zone) {
  const normalizedFqdn = fqdn.replace(/\.$/, '');
  const normalizedZone = zone.replace(/\.$/, '');

  if (normalizedFqdn === normalizedZone) {
    return normalizedZone;
  }

  return normalizedFqdn.slice(0, -(normalizedZone.length + 1));
}

function normalizeRecordName(record) {
  return String(record || '').replace(/\.$/, '').toLowerCase();
}

function normalizeTxtValue(record) {
  return String(record || '').trim();
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function promptOrThrow(questions, cancelMessage = 'Operation cancelled.') {
  return prompts(questions, {
    onCancel: () => {
      throw new Error(cancelMessage);
    }
  });
}

async function waitWithCountdown(totalMs, label) {
  let remainingMs = totalMs;

  while (remainingMs > 0) {
    const remainingSeconds = Math.ceil(remainingMs / 1000);
    console.log(pc.dim(`${label} ${remainingSeconds}s remaining...`));
    const stepMs = Math.min(10000, remainingMs);
    await sleep(stepMs);
    remainingMs -= stepMs;
  }
}

function isAcmeDnsAuthorizationPendingError(error) {
  return typeof error?.message === 'string'
    && error.message.startsWith('Authorization not found in DNS TXT record: _acme-challenge.');
}

async function chooseInitialDnsValidationDelay() {
  const response = await promptOrThrow({
    type: 'select',
    name: 'delayMs',
    message: 'Start ACME DNS validation now or wait a little longer?',
    choices: [
      { title: 'Validate now', value: 0 },
      { title: 'Wait 30 seconds', value: 30000 },
      { title: 'Wait 60 seconds', value: 60000 },
      { title: 'Wait 90 seconds', value: 90000 }
    ],
    initial: 0
  }, 'Certificate issuance cancelled.');

  return response.delayMs ?? 0;
}

async function chooseDnsRetryDelay(attempt) {
  const response = await promptOrThrow({
    type: 'select',
    name: 'delayMs',
    message: `Let's Encrypt still could not resolve the DNS TXT record on attempt ${attempt}. What should we do next?`,
    choices: [
      { title: 'Retry now', value: 0 },
      { title: 'Wait 30 seconds and retry', value: 30000 },
      { title: 'Wait 60 seconds and retry', value: 60000 },
      { title: 'Wait 120 seconds and retry', value: 120000 },
      { title: 'Stop and exit', value: null }
    ],
    initial: 1
  }, 'Certificate issuance cancelled.');

  return response.delayMs;
}

function flattenTxtAnswers(records) {
  return records.map((entry) => entry.join(''));
}

async function getAuthoritativeResolvers(zone) {
  const nameservers = await resolveNs(zone);
  const lookups = await Promise.allSettled(
    nameservers.map(async (serverName) => {
      const addressLookups = await Promise.allSettled([
        resolve4(serverName),
        resolve6(serverName)
      ]);

      return addressLookups
        .filter((lookup) => lookup.status === 'fulfilled')
        .flatMap((lookup) => lookup.value);
    })
  );

  return [...new Set(
    lookups
      .filter((lookup) => lookup.status === 'fulfilled')
      .flatMap((lookup) => lookup.value)
  )];
}

async function queryTxtFromServer(serverAddress, hostname) {
  const resolver = new Resolver();
  resolver.setServers([serverAddress]);

  try {
    return flattenTxtAnswers(await resolver.resolveTxt(hostname));
  } catch (error) {
    if (
      error.code === 'ENODATA' ||
      error.code === 'ENOTFOUND' ||
      error.code === 'ESERVFAIL' ||
      error.code === 'REFUSED' ||
      error.code === 'ECONNREFUSED' ||
      error.code === 'ETIMEOUT' ||
      error.code === 'EAI_AGAIN'
    ) {
      return [];
    }

    throw error;
  }
}

async function askForCpanelCredentials() {
  return promptOrThrow([
    {
      type: 'text',
      name: 'host',
      message: 'cPanel host',
      validate: (value) => (value ? true : 'Host is required.')
    },
    {
      type: 'number',
      name: 'port',
      message: 'cPanel port',
      initial: 2083
    },
    {
      type: 'text',
      name: 'username',
      message: 'cPanel username',
      validate: (value) => (value ? true : 'Username is required.')
    },
    {
      type: 'password',
      name: 'password',
      message: 'cPanel password or API password',
      validate: (value) => (value ? true : 'Password is required.')
    }
  ], 'Setup cancelled.');
}

function accountLabel(account) {
  return `${account.name} (${account.username}@${account.host}:${account.port})`;
}

async function askForAccountName(defaultValue) {
  const answer = await promptOrThrow({
    type: 'text',
    name: 'name',
    message: 'Saved account name',
    initial: defaultValue,
    validate: (value) => (value ? true : 'Name is required.')
  }, 'Setup cancelled.');

  return answer.name;
}

async function selectOrCreateCpanelAccount() {
  const savedAccounts = await loadAccounts();

  if (savedAccounts.length === 0) {
    const credentials = await askForCpanelCredentials();
    const saveAnswer = await promptOrThrow({
      type: 'confirm',
      name: 'shouldSave',
      message: `Save this cPanel account locally in ${getAccountsFilePath()}?`,
      initial: true
    }, 'Setup cancelled.');

    if (saveAnswer.shouldSave) {
      const name = await askForAccountName(credentials.host);
      await saveAccounts(upsertAccount(savedAccounts, { ...credentials, name }));
      console.log(pc.green('Saved account locally.'));
    }

    return credentials;
  }

  const selection = await promptOrThrow({
    type: 'select',
    name: 'accountChoice',
    message: 'Choose a cPanel account',
    choices: [
      ...savedAccounts.map((account, index) => ({
        title: accountLabel(account),
        value: index
      })),
      { title: 'Add new account', value: 'new' }
    ],
    initial: 0
  }, 'Setup cancelled.');

  if (selection.accountChoice !== 'new') {
    const selectedAccount = savedAccounts[selection.accountChoice];
    return {
      host: selectedAccount.host,
      port: selectedAccount.port,
      username: selectedAccount.username,
      password: selectedAccount.password
    };
  }

  const credentials = await askForCpanelCredentials();
  const saveAnswer = await promptOrThrow({
    type: 'confirm',
    name: 'shouldSave',
    message: `Save this cPanel account locally in ${getAccountsFilePath()}?`,
    initial: true
  }, 'Setup cancelled.');

  if (saveAnswer.shouldSave) {
    const name = await askForAccountName(credentials.host);
    await saveAccounts(upsertAccount(savedAccounts, { ...credentials, name }));
    console.log(pc.green('Saved account locally.'));
  }

  return credentials;
}

async function chooseDomains(client) {
  let detectedDomains = [];

  try {
    detectedDomains = await client.listDomains();
  } catch (error) {
    console.log(pc.yellow(`Could not fetch domains from cPanel: ${error.message}`));
  }

  const modeAnswer = await promptOrThrow({
    type: detectedDomains.length ? 'select' : null,
    name: 'mode',
    message: 'How do you want to choose the domains?',
    choices: [
      { title: 'Select from cPanel domains', value: 'cpanel' },
      { title: 'Enter domains manually', value: 'manual' }
    ],
    initial: 0
  }, 'Setup cancelled.');

  const wildcardAnswer = await promptOrThrow({
    type: 'confirm',
    name: 'wildcard',
    message: 'Do you want a wildcard certificate?',
    initial: false
  }, 'Setup cancelled.');

  if (detectedDomains.length && modeAnswer.mode !== 'manual') {
    if (wildcardAnswer.wildcard) {
      const selection = await promptOrThrow({
        type: 'select',
        name: 'baseDomain',
        message: 'Base domain for the wildcard certificate',
        choices: detectedDomains
          .filter((domain) => !domain.includes('*'))
          .map((domain) => ({ title: domain, value: domain }))
      }, 'Setup cancelled.');

      return buildWildcardDomains(selection.baseDomain);
    }

    const selection = await promptOrThrow([
      {
        type: 'select',
        name: 'primary',
        message: 'Primary certificate domain',
        choices: detectedDomains.map((domain) => ({ title: domain, value: domain }))
      },
      {
        type: 'confirm',
        name: 'includeWww',
        message: 'Include www alias if applicable?',
        initial: true
      },
      {
        type: 'list',
        name: 'extraDomains',
        message: 'Extra SAN domains (comma separated, optional)',
        separator: ','
      }
    ], 'Setup cancelled.');

    const domains = [
      selection.primary,
      ...(selection.includeWww && !selection.primary.startsWith('www.') ? [`www.${selection.primary}`] : []),
      ...(selection.extraDomains || [])
    ].filter(Boolean);

    return normalizeDomainList(domains.join(','));
  }

  const manual = await promptOrThrow([
    ...(wildcardAnswer.wildcard
      ? [
          {
            type: 'text',
            name: 'baseDomain',
            message: 'Base domain for the wildcard certificate',
            validate: (value) => (value ? true : 'Enter a base domain.')
          }
        ]
      : [
          {
            type: 'text',
            name: 'domains',
            message: 'Domains for the certificate (comma separated)',
            validate: (value) => normalizeDomainList(value).length > 0 || 'Enter at least one domain.'
          }
        ])
  ], 'Setup cancelled.');

  if (wildcardAnswer.wildcard) {
    return buildWildcardDomains(manual.baseDomain);
  }

  return normalizeDomainList(manual.domains);
}

async function askForCertificateOptions() {
  return promptOrThrow([
    {
      type: 'text',
      name: 'email',
      message: 'Email for Let\'s Encrypt account',
      validate: (value) => (value && value.includes('@') ? true : 'A valid email is required.')
    },
    {
      type: 'select',
      name: 'challengeType',
      message: 'Challenge method',
      choices: [
        { title: 'DNS-01 (manual TXT record)', value: 'dns-01' },
        { title: 'HTTP-01 (manual challenge file)', value: 'http-01' }
      ],
      initial: 0
    }
  ], 'Setup cancelled.');
}

async function validateWildcardConfiguration(domains, challengeType) {
  const hasWildcard = domains.some(isWildcardDomain);

  if (!hasWildcard) {
    return;
  }

  if (challengeType !== 'dns-01') {
    throw new Error('Wildcard certificates require DNS-01 validation. HTTP-01 cannot validate wildcard domains.');
  }

  const hasBaseDomain = domains.some((domain) => !isWildcardDomain(domain));

  if (!hasBaseDomain) {
    console.log(pc.yellow('Tip: include the base domain too, for example "example.com, *.example.com", so cPanel has a clear installation target.'));
  }
}

async function createDnsAutomation(cpanel, { autoManageDns } = {}) {
  let preference = autoManageDns;
  let preferencePromise;
  let knownZones;
  const cleanupTasks = [];
  const hostRecords = new Map();
  const hostRecordLocks = new Map();
  const hostPrepared = new Set();
  let readinessPromise;

  async function shouldAutoManageDns() {
    if (preference !== undefined) {
      return preference;
    }

    if (preferencePromise) {
      return preferencePromise;
    }

    preferencePromise = (async () => {
      const answer = await promptOrThrow({
        type: 'confirm',
        name: 'autoDns',
        message: 'Automatically add DNS TXT challenge records through cPanel?',
        initial: true
      }, 'Certificate issuance cancelled.');

      preference = Boolean(answer.autoDns);
      return preference;
    })();

    return preferencePromise;
  }

  async function getKnownZones() {
    if (!knownZones) {
      knownZones = await cpanel.listDomains();
    }

    return knownZones;
  }

  async function fetchTxtRecordsForHost(zone, relativeName, challengeHost) {
    const lookups = await Promise.allSettled([
      cpanel.fetchZoneRecords({
        zone,
        name: relativeName,
        type: 'TXT'
      }),
      cpanel.fetchZoneRecords({
        zone,
        name: challengeHost,
        type: 'TXT'
      })
    ]);

    const merged = [];
    const seenLines = new Set();

    for (const lookup of lookups) {
      if (lookup.status !== 'fulfilled') {
        continue;
      }

      for (const record of lookup.value) {
        const line = record.line ?? record.Line;
        if (!line || seenLines.has(String(line))) {
          continue;
        }

        seenLines.add(String(line));
        merged.push(record);
      }
    }

    return merged.filter((record) => {
      const name = normalizeRecordName(record.name || record.record || record.dname);
      return name === normalizeRecordName(relativeName) || name === normalizeRecordName(challengeHost);
    });
  }

  async function createRecord(identifier, value) {
    if (!(await shouldAutoManageDns())) {
      return false;
    }

    const challengeHost = getDnsChallengeRecord(identifier.value);
    const trackedValues = hostRecords.get(challengeHost);

    if (trackedValues?.has(value)) {
      return true;
    }

    const zones = await getKnownZones();
    const zone = resolveDnsZone(identifier.value, zones);

    if (!zone) {
      throw new Error(`Could not determine which cPanel DNS zone should contain ${challengeHost}.`);
    }

    const relativeName = buildRelativeRecordName(challengeHost, zone);
    const existingLock = hostRecordLocks.get(challengeHost) || Promise.resolve();

    const nextLock = existingLock.then(async () => {
      if (!hostPrepared.has(challengeHost)) {
        try {
          const existingRecords = await fetchTxtRecordsForHost(zone, relativeName, challengeHost);

          const staleRecords = existingRecords.filter((record) => {
            const line = record.line ?? record.Line;
            const txtData = record.txtdata || record.Txtdata || record.data;
            return line && txtData;
          });

          if (staleRecords.length > 0) {
            console.log(pc.dim(`Removing ${staleRecords.length} existing DNS TXT record(s) for ${challengeHost} ...`));
          }

          for (const record of staleRecords) {
            const line = record.line ?? record.Line;
            await cpanel.removeZoneRecord({
              zone,
              line
            });
          }
        } catch (error) {
          console.log(pc.yellow(`Could not clean old DNS TXT records automatically: ${error.message}`));
        }

        hostPrepared.add(challengeHost);
      }

      const existingRecords = await fetchTxtRecordsForHost(zone, relativeName, challengeHost);
      const alreadyExists = existingRecords.some((record) => {
        const txtData = record.txtdata || record.Txtdata || record.data;
        return normalizeTxtValue(txtData) === value;
      });

      if (alreadyExists) {
        console.log(pc.dim(`DNS TXT record already exists for ${challengeHost}; skipping duplicate add.`));
      } else {
        console.log(pc.dim(`Adding DNS TXT record in cPanel zone ${zone} ...`));
        await cpanel.addTxtRecord({
          zone,
          name: relativeName,
          value
        });
        console.log(pc.green(`DNS TXT record added for ${challengeHost}.`));
      }

      cleanupTasks.push({ zone, challengeHost, relativeName, value });
      const expectedValues = hostRecords.get(challengeHost) || new Set();
      expectedValues.add(value);
      hostRecords.set(challengeHost, expectedValues);
    });

    hostRecordLocks.set(challengeHost, nextLock);
    await nextLock;
    return true;
  }

  async function waitForExpectedDns(challengeHost, zone, expectedValues) {
    const expected = [...expectedValues];
    const authoritativeResolvers = await getAuthoritativeResolvers(zone);

    if (authoritativeResolvers.length === 0) {
      throw new Error(`Could not resolve any authoritative DNS server addresses for ${zone}.`);
    }

    const timeoutMs = 180000;
    const intervalMs = 5000;
    const deadline = Date.now() + timeoutMs;

    while (Date.now() < deadline) {
      const authoritativeChecks = await Promise.allSettled(
        authoritativeResolvers.map(async (serverName) => ({
          serverName,
          values: await queryTxtFromServer(serverName, challengeHost)
        }))
      );

      const fulfilledAuthoritativeChecks = authoritativeChecks
        .filter((entry) => entry.status === 'fulfilled')
        .map((entry) => entry.value);

      const allAuthoritativeMatch =
        fulfilledAuthoritativeChecks.length > 0 &&
        fulfilledAuthoritativeChecks.every(({ values }) => expected.every((value) => values.includes(value)));

      if (allAuthoritativeMatch) {
        console.log(pc.green(`DNS propagated on authoritative DNS for ${challengeHost}.`));

        const publicChecks = await Promise.allSettled(
          PUBLIC_DNS_RESOLVERS.map(async (serverName) => ({
            serverName,
            values: await queryTxtFromServer(serverName, challengeHost)
          }))
        );

        const fulfilledPublicChecks = publicChecks
          .filter((entry) => entry.status === 'fulfilled')
          .map((entry) => entry.value);

        const allPublicMatch =
          fulfilledPublicChecks.length > 0 &&
          fulfilledPublicChecks.every(({ values }) => expected.every((value) => values.includes(value)));

        if (allPublicMatch) {
          console.log(pc.green(`DNS propagated on public recursive resolvers for ${challengeHost}.`));
          return;
        }

        const reachablePublicResolvers = fulfilledPublicChecks.length;
        console.log(
          pc.dim(
            `Waiting for public DNS resolvers to publish ${challengeHost} on ${reachablePublicResolvers}/${PUBLIC_DNS_RESOLVERS.length} reachable resolver(s)...`
          )
        );
        await sleep(intervalMs);
        continue;
      }

      const reachableResolvers = fulfilledAuthoritativeChecks.length;
      console.log(pc.dim(`Waiting for authoritative DNS to publish ${challengeHost} on ${reachableResolvers}/${authoritativeResolvers.length} reachable resolver(s)...`));
      await sleep(intervalMs);
    }

    throw new Error(`Timed out waiting for authoritative DNS propagation for ${challengeHost}.`);
  }

  async function waitForDnsReadiness() {
    if (readinessPromise) {
      return readinessPromise;
    }

    readinessPromise = (async () => {
      await sleep(300);
      await Promise.all([...hostRecordLocks.values()]);

      const tasks = [...hostRecords.entries()]
        .map(([challengeHost, expectedValues]) => {
          const task = cleanupTasks.find((entry) => entry.challengeHost === challengeHost);

          if (!task || expectedValues.size === 0) {
            throw new Error(`Missing DNS automation state for ${challengeHost}.`);
          }

          return {
            challengeHost,
            zone: task.zone,
            expectedValues
          };
        })
        .sort((a, b) => a.challengeHost.localeCompare(b.challengeHost));

      console.log('');
      console.log(pc.bold('DNS challenge records:'));
      for (const task of tasks) {
        console.log(`Host: ${pc.cyan(task.challengeHost)}`);
        [...task.expectedValues].forEach((value, index) => {
          console.log(`Value ${index + 1}: ${pc.green(value)}`);
        });
        console.log('');
      }

      const response = await promptOrThrow({
        type: 'confirm',
        name: 'confirmed',
        message: `Continue after these DNS TXT records are ready and propagated?`,
        initial: true
      }, 'Certificate issuance cancelled.');

      if (!response.confirmed) {
        throw new Error('Certificate issuance cancelled by user.');
      }

      for (const task of tasks) {
        await waitForExpectedDns(task.challengeHost, task.zone, task.expectedValues);
      }

      const validationDelayMs = await chooseInitialDnsValidationDelay();
      if (validationDelayMs > 0) {
        await waitWithCountdown(validationDelayMs, 'Waiting before ACME validation:');
      }
      console.log(pc.dim(`Waiting for Let's Encrypt to validate DNS challenges ...`));
    })();

    return readinessPromise;
  }

  async function cleanupRecord(identifier, value) {
    const challengeHost = getDnsChallengeRecord(identifier.value);
    const taskIndex = cleanupTasks.findIndex((task) => task.challengeHost === challengeHost && task.value === value);

    if (taskIndex === -1) {
      return;
    }

    const [task] = cleanupTasks.splice(taskIndex, 1);
    const hasMoreTrackedRecordsForHost = cleanupTasks.some((entry) => entry.challengeHost === challengeHost);

    try {
      const records = await fetchTxtRecordsForHost(task.zone, task.relativeName, task.challengeHost);

      const matches = records.filter((record) => {
        const line = record.line ?? record.Line;
        const name = record.name || record.record || record.dname;
        const txtData = record.txtdata || record.Txtdata || record.data;

        return (
          line &&
          name &&
          txtData &&
          normalizeRecordName(name) === normalizeRecordName(task.challengeHost) &&
          (
            !hasMoreTrackedRecordsForHost ||
            normalizeTxtValue(txtData) === task.value
          )
        );
      });

      for (const record of matches) {
        const line = record.line ?? record.Line;
        await cpanel.removeZoneRecord({
          zone: task.zone,
          line
        });
      }

      if (matches.length > 0) {
        console.log(
          pc.dim(
            hasMoreTrackedRecordsForHost
              ? `Cleaned up DNS TXT record for ${task.challengeHost}.`
              : `Cleaned up remaining DNS TXT records for ${task.challengeHost}.`
          )
        );
      }
    } catch (error) {
      console.log(pc.yellow(`Could not clean up DNS TXT record automatically: ${error.message}`));
    }
  }

  return {
    createRecord,
    cleanupRecord,
    waitForDnsReadiness,
    getAutoManageDnsPreference: () => preference
  };
}

async function requestCertificateWithRetry({ cpanel, email, domains, challengeType }) {
  let attempt = 1;
  let autoManageDnsPreference;

  while (true) {
    const dnsAutomation = await createDnsAutomation(cpanel, {
      autoManageDns: autoManageDnsPreference
    });

    try {
      if (attempt > 1) {
        console.log('');
        console.log(pc.bold(`Retrying certificate request (attempt ${attempt})...`));
      }

      return await issueCertificate({
        email,
        domains,
        challengeType,
        staging: false,
        onChallenge: async ({ challengeType: activeChallengeType, identifier, challenge, keyAuthorization }) => {
          if (activeChallengeType === 'dns-01') {
            const recordValue = keyAuthorization;
            try {
              const autoManaged = await dnsAutomation.createRecord(identifier, recordValue);

              if (!autoManaged) {
                return { skipDefaultLog: false };
              }
            } catch (error) {
              console.log(pc.yellow(`Automatic DNS setup failed: ${error.message}`));
              console.log(pc.dim('You can create the TXT record manually, then continue.'));
              return { skipDefaultLog: false };
            }

            await dnsAutomation.waitForDnsReadiness();
            return { skipDefaultLog: true, skipPrompt: true };
          }

          if (activeChallengeType !== 'http-01') {
            return;
          }

          await maybeAutoUploadHttpChallenge(cpanel, identifier, challenge, keyAuthorization);
        },
        onChallengeRemove: async ({ challengeType: activeChallengeType, identifier, keyAuthorization }) => {
          if (activeChallengeType !== 'dns-01') {
            return;
          }

          await dnsAutomation.cleanupRecord(identifier, keyAuthorization);
        }
      });
    } catch (error) {
      autoManageDnsPreference = dnsAutomation.getAutoManageDnsPreference();

      if (challengeType !== 'dns-01' || !isAcmeDnsAuthorizationPendingError(error)) {
        throw error;
      }

      console.log('');
      console.log(pc.yellow(`Let's Encrypt could not resolve the DNS TXT record yet.`));
      console.log(pc.dim(error.message));

      const retryDelayMs = await chooseDnsRetryDelay(attempt);
      if (retryDelayMs === null) {
        throw new Error('Certificate issuance stopped before DNS validation succeeded.');
      }

      if (retryDelayMs > 0) {
        await waitWithCountdown(retryDelayMs, 'Waiting before retrying the ACME order:');
      }

      attempt += 1;
    }
  }
}

async function maybeAutoUploadHttpChallenge(cpanel, identifier, challenge, keyAuthorization) {
  const autoAnswer = await promptOrThrow({
    type: 'confirm',
    name: 'autoUpload',
    message: `Automatically upload the HTTP-01 challenge file to cPanel for ${identifier.value}?`,
    initial: true
  }, 'Certificate issuance cancelled.');

  if (!autoAnswer.autoUpload) {
    return;
  }

  let suggestedDir = 'public_html/.well-known/acme-challenge';

  try {
    const domainData = await cpanel.getDomainData(identifier.value);
    if (domainData?.documentroot) {
      suggestedDir = path.posix.join(domainData.documentroot, '.well-known', 'acme-challenge');
    }
  } catch (error) {
    console.log(pc.yellow(`Could not detect the document root automatically: ${error.message}`));
  }

  const uploadAnswer = await promptOrThrow({
    type: 'text',
    name: 'directory',
    message: 'Challenge directory in cPanel',
    initial: suggestedDir,
    validate: (value) => (value ? true : 'Directory is required.')
  }, 'Certificate issuance cancelled.');

  console.log('');
  console.log(pc.dim(`Uploading ${challenge.token} to ${uploadAnswer.directory} ...`));

  try {
    await cpanel.uploadTextFile({
      dir: uploadAnswer.directory,
      filename: challenge.token,
      content: keyAuthorization
    });

    console.log(pc.green('Challenge file uploaded to cPanel.'));
  } catch (error) {
    console.log(pc.yellow(`Automatic upload failed: ${error.message}`));
    console.log(pc.dim('You can create the file manually, then continue.'));
  }
}

async function fetchLetsEncryptRootCertificate() {
  const response = await fetch(LETS_ENCRYPT_ROOT_URLS.production);

  if (!response.ok) {
    throw new Error(`Could not fetch the Let's Encrypt root certificate from ${LETS_ENCRYPT_ROOT_URLS.production}`);
  }

  return response.text();
}

async function main() {
  banner();

  const cpanelCredentials = await selectOrCreateCpanelAccount();
  const cpanel = new CpanelClient(cpanelCredentials);
  const domains = await chooseDomains(cpanel);
  const certificateOptions = await askForCertificateOptions();
  await validateWildcardConfiguration(domains, certificateOptions.challengeType);
  const installDomain = findInstallTarget(domains);

  console.log('');
  console.log(pc.bold('Requesting certificate...'));
  console.log(pc.dim(`Domains: ${domains.join(', ')}`));
  console.log(pc.dim(`Challenge: ${certificateOptions.challengeType}`));
  console.log(pc.dim(`Install target: ${installDomain}`));

  const issued = await requestCertificateWithRetry({
    cpanel,
    email: certificateOptions.email,
    domains,
    challengeType: certificateOptions.challengeType
  });

  const { cert, cabundle } = splitPemChain(issued.fullchain);
  const letsEncryptRoot = await fetchLetsEncryptRootCertificate();
  const cpanelCabundle = appendPemChain(cabundle, letsEncryptRoot);

  console.log('');
  console.log(pc.bold('Installing certificate in cPanel...'));

  const installResult = await cpanel.installSsl({
    domain: installDomain,
    cert,
    key: issued.privateKey,
    cabundle: cpanelCabundle
  });

  console.log('');
  console.log(pc.green(pc.bold('Success')));
  console.log(installResult.message || `Certificate installed for ${installDomain}.`);
}

main().catch((error) => {
  console.error('');
  console.error(pc.red(pc.bold('Failed')));
  console.error(pc.red(error.message));
  process.exitCode = 1;
});
