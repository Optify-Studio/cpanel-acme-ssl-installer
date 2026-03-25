import acme from 'acme-client';
import prompts from 'prompts';
import pc from 'picocolors';

function challengeRecordName(identifier) {
  return `_acme-challenge.${identifier.value.replace(/^\*\./, '')}`;
}

async function waitForUser(message) {
  const response = await prompts({
    type: 'confirm',
    name: 'confirmed',
    message,
    initial: true
  }, {
    onCancel: () => {
      throw new Error('Certificate issuance cancelled by user.');
    }
  });

  if (!response.confirmed) {
    throw new Error('Certificate issuance cancelled by user.');
  }
}

function logChallengeInstructions(challengeType, identifier, challenge, keyAuthorization) {
  if (challengeType === 'dns-01') {
    const recordName = challengeRecordName(identifier);
    const recordValue = keyAuthorization;

    console.log('');
    console.log(pc.bold('Create this DNS TXT record:'));
    console.log(`Host: ${pc.cyan(recordName)}`);
    console.log(`Value: ${pc.green(recordValue)}`);
    console.log('');
    console.log(pc.dim('Wait for DNS propagation before continuing.'));
    return;
  }

  console.log('');
  console.log(pc.bold('Create this HTTP challenge file:'));
  console.log(`URL path: ${pc.cyan(`/.well-known/acme-challenge/${challenge.token}`)}`);
  console.log(`Content: ${pc.green(keyAuthorization)}`);
  console.log('');
  console.log(pc.dim(`Upload that file under the document root for ${identifier.value}.`));
}

export async function issueCertificate({
  email,
  domains,
  challengeType,
  staging = false,
  onChallenge,
  onChallengeRemove
}) {
  const accountKey = await acme.crypto.createPrivateKey();
  const [privateKey, csr] = await acme.crypto.createCsr({
    commonName: domains[0],
    altNames: domains
  });

  const client = new acme.Client({
    directoryUrl: staging
      ? acme.directory.letsencrypt.staging
      : acme.directory.letsencrypt.production,
    accountKey
  });

  const certificate = await client.auto({
    csr,
    email,
    termsOfServiceAgreed: true,
    challengePriority: [challengeType],
    challengeCreateFn: async (authz, challenge, keyAuthorization) => {
      let challengeResponse;

      if (onChallenge) {
        challengeResponse = await onChallenge({
          challengeType,
          identifier: authz.identifier,
          challenge,
          keyAuthorization
        });
      }

      if (!challengeResponse?.skipDefaultLog) {
        logChallengeInstructions(challengeType, authz.identifier, challenge, keyAuthorization);
      }

      if (!challengeResponse?.skipPrompt) {
        await waitForUser(`Continue after the ${challengeType} challenge is ready?`);
      }
    },
    challengeRemoveFn: async (authz, challenge, keyAuthorization) => {
      if (!onChallengeRemove) {
        return;
      }

      await onChallengeRemove({
        challengeType,
        identifier: authz.identifier,
        challenge,
        keyAuthorization
      });
    }
  });

  return {
    privateKey: privateKey.toString(),
    fullchain: certificate.toString()
  };
}
