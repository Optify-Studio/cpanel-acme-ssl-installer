const USER_AGENT = 'cpanel-acme-ssl-installer';

function buildBasicAuth(username, password) {
  return `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;
}

function normalizeResult(payload) {
  if (!payload || typeof payload !== 'object') {
    return null;
  }

  if (payload.result && typeof payload.result === 'object') {
    return payload.result;
  }

  if ('status' in payload || 'data' in payload || 'errors' in payload || 'messages' in payload) {
    return payload;
  }

  return null;
}

function normalizeApi2Data(payload) {
  const result = payload?.cpanelresult;

  if (!result || !Array.isArray(result.data)) {
    return null;
  }

  return result.data;
}

export class CpanelClient {
  constructor({ host, port = 2083, username, password }) {
    this.host = host;
    this.port = port;
    this.username = username;
    this.password = password;
    this.baseUrl = `https://${host}:${port}/execute`;
    this.api2Url = `https://${host}:${port}/json-api/cpanel`;
  }

  async request(path, params = {}, options = {}) {
    const url = new URL(`${this.baseUrl}/${path}`);

    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') {
        url.searchParams.set(key, String(value));
      }
    });

    const response = await fetch(url, {
      method: options.method || 'GET',
      headers: {
        Authorization: buildBasicAuth(this.username, this.password),
        Accept: 'application/json',
        'User-Agent': USER_AGENT,
        ...(options.headers || {})
      },
      body: options.body
    });

    if (!response.ok) {
      throw new Error(`cPanel API request failed with ${response.status} ${response.statusText}`);
    }

    const rawBody = await response.text();
    let payload;

    try {
      payload = JSON.parse(rawBody);
    } catch {
      const preview = rawBody.trim().slice(0, 200).replace(/\s+/g, ' ');
      throw new Error(
        preview
          ? `cPanel returned a non-JSON response: ${preview}`
          : 'cPanel returned an empty response.'
      );
    }

    const result = normalizeResult(payload);

    if (!result) {
      throw new Error('Unexpected cPanel API response shape.');
    }

    if (result.status !== 1) {
      const message = result.errors?.join('; ') || result.messages?.join('; ') || 'Unknown cPanel API error.';
      throw new Error(message);
    }

    return result.data;
  }

  async requestForm(path, formData, options = {}) {
    const response = await fetch(`${this.baseUrl}/${path}`, {
      method: options.method || 'POST',
      headers: {
        Authorization: buildBasicAuth(this.username, this.password),
        Accept: 'application/json',
        'User-Agent': USER_AGENT,
        ...(options.headers || {})
      },
      body: formData
    });

    if (!response.ok) {
      throw new Error(`cPanel API request failed with ${response.status} ${response.statusText}`);
    }

    const rawBody = await response.text();
    let payload;

    try {
      payload = JSON.parse(rawBody);
    } catch {
      const preview = rawBody.trim().slice(0, 200).replace(/\s+/g, ' ');
      throw new Error(
        preview
          ? `cPanel returned a non-JSON response: ${preview}`
          : 'cPanel returned an empty response.'
      );
    }

    const result = normalizeResult(payload);

    if (!result) {
      throw new Error('Unexpected cPanel API response shape.');
    }

    if (result.status !== 1) {
      const message = result.errors?.join('; ') || result.messages?.join('; ') || 'Unknown cPanel API error.';
      throw new Error(message);
    }

    return result.data;
  }

  async api2Request(module, func, params = {}) {
    const url = new URL(this.api2Url);
    url.searchParams.set('cpanel_jsonapi_user', this.username);
    url.searchParams.set('cpanel_jsonapi_apiversion', '2');
    url.searchParams.set('cpanel_jsonapi_module', module);
    url.searchParams.set('cpanel_jsonapi_func', func);

    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') {
        url.searchParams.set(key, String(value));
      }
    });

    const response = await fetch(url, {
      method: 'GET',
      headers: {
        Authorization: buildBasicAuth(this.username, this.password),
        Accept: 'application/json',
        'User-Agent': USER_AGENT
      }
    });

    if (!response.ok) {
      throw new Error(`cPanel API2 request failed with ${response.status} ${response.statusText}`);
    }

    const rawBody = await response.text();
    let payload;

    try {
      payload = JSON.parse(rawBody);
    } catch {
      const preview = rawBody.trim().slice(0, 200).replace(/\s+/g, ' ');
      throw new Error(
        preview
          ? `cPanel returned a non-JSON API2 response: ${preview}`
          : 'cPanel returned an empty API2 response.'
      );
    }

    const data = normalizeApi2Data(payload);

    if (!data) {
      throw new Error('Unexpected cPanel API2 response shape.');
    }

    const first = data[0];
    const result = first?.result || first;

    if (result?.status === 0) {
      const message = result.statusmsg || payload?.cpanelresult?.error || 'Unknown cPanel API2 error.';
      throw new Error(message);
    }

    return data;
  }

  async listDomains() {
    const data = await this.request('DomainInfo/list_domains', {
      hide_temporary_domains: 1
    });

    return [
      data.main_domain,
      ...(data.sub_domains || []),
      ...(data.addon_domains || []),
      ...(data.parked_domains || [])
    ].filter(Boolean);
  }

  async getDomainData(domain) {
    return this.request('DomainInfo/single_domain_data', {
      domain,
      hide_temporary_domains: 1
    });
  }

  async uploadTextFile({ dir, filename, content }) {
    const form = new FormData();
    const blob = new Blob([content], { type: 'text/plain' });

    form.set('dir', dir);
    form.set('file-1', blob, filename);

    return this.requestForm('Fileman/upload_files', form);
  }

  async addTxtRecord({ zone, name, value, ttl = 60 }) {
    const data = await this.api2Request('ZoneEdit', 'add_zone_record', {
      domain: zone,
      name,
      type: 'TXT',
      txtdata: value,
      ttl,
      class: 'IN'
    });

    return data[0]?.result || data[0];
  }

  async fetchZoneRecords({ zone, name, type = 'TXT' }) {
    const data = await this.api2Request('ZoneEdit', 'fetchzone', {
      domain: zone
    });

    const records = data[0]?.record || [];
    const normalizedName = String(name || '').replace(/\.$/, '').toLowerCase();
    const normalizedType = String(type || '').toUpperCase();

    return records.filter((record) => {
      const recordName = String(record.name || record.record || record.dname || '').replace(/\.$/, '').toLowerCase();
      const recordType = String(record.type || '').toUpperCase();

      if (recordType !== normalizedType) {
        return false;
      }

      return !normalizedName || recordName === normalizedName;
    });
  }

  async removeZoneRecord({ zone, line }) {
    const data = await this.api2Request('ZoneEdit', 'remove_zone_record', {
      domain: zone,
      line
    });

    return data[0]?.result || data[0];
  }

  async installSsl({ domain, cert, key, cabundle }) {
    return this.request('SSL/install_ssl', {
      domain,
      cert,
      key,
      cabundle
    });
  }
}
