// V-14: outbound requests to user-supplied URLs.
//
// 1. Only http and https, with no credentials in the URL.
// 2. The host is resolved once and every address must be public.
// 3. The connection goes to the address that was checked, so a second DNS
//    answer cannot change the destination.
// 4. Redirects are not followed and the response body is never read.
//
// Any code that later delivers events must use this too: a host that was
// public at registration can point somewhere else by then.

const dns = require('dns/promises');
const http = require('http');
const https = require('https');
const net = require('net');

const TIMEOUT_MS = 5000;

// IANA special-purpose ranges.
const blocked = new net.BlockList();
for (const [address, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) blocked.addSubnet(address, prefix, 'ipv4');
for (const [address, prefix] of [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20],
]) blocked.addSubnet(address, prefix, 'ipv6');

// All public IPv6 unicast is inside 2000::/3. Loopback, link-local, private,
// IPv4-mapped and NAT64 addresses are outside it.
const globalIpv6 = new net.BlockList();
globalIpv6.addSubnet('2000::', 3, 'ipv6');

function isPublicAddress(address) {
  const family = net.isIP(address);
  if (family === 4) return !blocked.check(address, 'ipv4');
  if (family === 6) return globalIpv6.check(address, 'ipv6') && !blocked.check(address, 'ipv6');
  return false;
}

class DestinationNotAllowed extends Error {}

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('timeout')), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// Returns { url, address, family } or throws DestinationNotAllowed.
async function resolveDestination(input, { lookup = dns.lookup, isAllowed = isPublicAddress } = {}) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new DestinationNotAllowed('invalid url');
  }
  if (!['http:', 'https:'].includes(url.protocol)) throw new DestinationNotAllowed('scheme');
  if (url.username || url.password) throw new DestinationNotAllowed('credentials in url');

  const host = url.hostname.replace(/^\[|\]$/g, '');
  let addresses;
  if (net.isIP(host)) {
    addresses = [{ address: host, family: net.isIP(host) }];
  } else {
    try {
      addresses = await withTimeout(lookup(host, { all: true }), TIMEOUT_MS);
    } catch {
      throw new DestinationNotAllowed('host does not resolve');
    }
  }
  if (addresses.length === 0 || !addresses.every((a) => isAllowed(a.address))) {
    throw new DestinationNotAllowed('address');
  }
  return { url, ...addresses[0] };
}

// True if the destination answered with a 2xx status.
function isReachable({ url, address, family }) {
  return new Promise((resolve) => {
    const request = (url.protocol === 'https:' ? https : http).request(url, {
      method: 'GET',
      agent: false,
      signal: AbortSignal.timeout(TIMEOUT_MS),
      lookup: (_host, options, done) =>
        options.all ? done(null, [{ address, family }]) : done(null, address, family),
    });
    request.on('response', (response) => {
      resolve(response.statusCode >= 200 && response.statusCode < 300);
      response.destroy();
    });
    request.on('error', () => resolve(false));
    request.end();
  });
}

module.exports = { resolveDestination, isReachable, isPublicAddress, DestinationNotAllowed };
