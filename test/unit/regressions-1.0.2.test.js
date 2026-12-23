'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const vscode = require('vscode');
const aes = require('../../dist/aes/operations');
const encoders = require('../../dist/encoders/operations');
const jwt = require('../../dist/jwt/operations');
const utils = require('../../dist/utils/operations');
const { formatJsonText } = require('../../dist/utils/json');
const { smartDetectAndDecode } = require('../../dist/smart/operations');
const { smartDecode } = require('../../dist/smart/smartDecode');

const context = { commandId: 'test', settings: { preferredEncoding: 'utf8' } };
const smartContext = { commandId: 'test', settings: { smartDecodeMinimumConfidence: 45, smartDecodeMaxCandidates: 8 } };
const options = { minimumConfidence: 45, maxCandidates: 8, showLowConfidence: false };
const top = (input) => smartDecode(input, options)[0];
const b64url = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

test('JSON formatting preserves numbers and duplicate keys', () => {
  const source = '{"id":12345678901234567890,"p":1.0,"a":1,"a":2}';
  assert.equal(utils.jsonMinify.run(utils.jsonPretty.run(source).text).text, source);
  assert.match(utils.jsonPretty.run(source).text, /"id": 12345678901234567890,\n/);
  assert.match(top(source).output, /12345678901234567890/);
});

test('JSON formatting matches JSON.stringify layout', () => {
  for (const value of [{}, [], [[]], { a: [], b: {}, c: [1, { d: null }] }, 'x', 1, true, { 'k:{,"\\': 'v]}, \n"\\' }]) {
    const spaced = JSON.stringify(value, null, 7);
    assert.equal(formatJsonText(spaced), JSON.stringify(value, null, 2));
    assert.equal(formatJsonText(spaced, ''), JSON.stringify(value));
  }
});

test('JSON formatting handles very long strings', () => {
  const source = JSON.stringify({ x: '\\n"'.repeat(3e6), y: [1] });
  assert.ok(formatJsonText(source, '') === source);
});

test('Binary decode output is hex in the side panel, never lossy text', () => {
  const bytes = Buffer.from('00ff80fe', 'hex');
  for (const result of [
    encoders.base64Decode.run(bytes.toString('base64')),
    encoders.base64UrlDecode.run(bytes.toString('base64url')),
    encoders.hexDecode.run(bytes.toString('hex'))
  ]) {
    assert.equal(result.text, '00ff80fe');
    assert.equal(result.outputMode, 'sidePanel');
    assert.match(result.warnings[0], /binary/);
  }
  assert.equal(encoders.hexDecode.run('0x616263').text, 'abc');
});

function gcmDecrypt(encoding, plaintext, tagBytes = 16) {
  const key = Buffer.alloc(32, 1);
  const iv = Buffer.alloc(12, 2);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  vscode.__reset();
  vscode.__setQuickPickResponses(['hex']);
  vscode.__setInputBoxResponses([key.toString('hex')]);
  return aes.aesGcmDecrypt.run(JSON.stringify({
    encoding,
    iv: iv.toString(encoding),
    ciphertext: ciphertext.toString(encoding),
    tag: cipher.getAuthTag().subarray(0, tagBytes).toString(encoding)
  }), context);
}

test('AES-GCM decrypts hex payloads and rejects truncated tags', async () => {
  assert.equal((await gcmDecrypt('hex', 'hello')).text, 'hello');
  assert.equal((await gcmDecrypt('base64', 'hello')).text, 'hello');
  await assert.rejects(() => gcmDecrypt('base64', 'hello', 4), /tag length/);
  const binary = await gcmDecrypt('hex', Buffer.from('ff00', 'hex'));
  assert.equal(binary.text, 'ff00');
  assert.equal(binary.outputMode, 'sidePanel');
});

test('Dismissing the AES encoding picker cancels the operation', async () => {
  vscode.__reset();
  vscode.__setQuickPickResponses([undefined, 'Generate secure random IV/nonce']);
  vscode.__setInputBoxResponses(['1234567890abcdef']);
  await assert.rejects(() => aes.aesCbcEncrypt.run('x', context), /cancelled/);
});

test('JWT decode handles unsecured tokens and out-of-range dates', () => {
  const unsecured = jwt.jwtDecode.run(`${b64url({ alg: 'none' })}.${b64url({ sub: 'a' })}.`, context);
  assert.match(unsecured.warnings.join('\n'), /alg=none/);
  assert.throws(() => jwt.jwtDecode.run(`${b64url({ alg: 'HS256' })}.${b64url({ sub: 'a' })}.`, context), /Malformed JWT/);
  const far = JSON.parse(jwt.jwtDecode.run(`${b64url({ alg: 'HS256' })}.${b64url({ exp: 1e15 })}.sig`, context).text);
  assert.equal(far.payload.exp, 1e15);
  assert.equal(far.payload.exp_iso, undefined);
});

test('HTML, timestamp, UUID and 0x edge cases', () => {
  assert.equal(encoders.htmlDecode.run('&nbsp;&copy;&euro;&#x110000;&#xD800;&unknown;').text, '\u00a0©€&#x110000;&#xD800;&unknown;');
  assert.throws(() => utils.unixDecode.run('17000000000'), /failed/);
  assert.equal(top('018f3c5e-7b1a-7c3d-9e2f-1a2b3c4d5e6f').kind, 'uuid');
  assert.equal(top('0x68656c6c6f20776f726c64').output, 'hello world');
});

test('Smart Detect still extracts tokens, armor, SAML and Rails values', () => {
  const token = `${b64url({ alg: 'HS256' })}.${b64url({ sub: 'a' })}.c2lnbmF0dXJl`;
  assert.equal(top(`the token is ${token}. Please check`).kind, 'jwt');
  const jwe = `${b64url({ alg: 'dir', enc: 'A256GCM' })}..${'a'.repeat(16)}.${'b'.repeat(16)}.${'c'.repeat(22)}`;
  assert.equal(top(`value: ${jwe}`).kind, 'jwe');
  assert.equal(top('-----BEGIN PGP MESSAGE-----\r\nabc\r\n-----END PGP MESSAGE-----\r\n').kind, 'openpgp');
  const saml = top('<samlp:Response><saml:Issuer Format="x">idp</saml:Issuer><saml:AudienceRestriction><saml:Audience>app</saml:Audience></saml:AudienceRestriction><ds:Signature/></samlp:Response>');
  assert.equal(saml.metadata.issuer, 'idp');
  assert.equal(saml.metadata.audience, 'app');
  assert.equal(saml.metadata.signaturePresent, true);
  const rails = smartDecode(`${'a'.repeat(24)}--${'b'.repeat(40)}`, options);
  assert.ok(rails.some((candidate) => candidate.kind === 'webFrameworkToken'));
});

test('Smart Detect stays fast on adversarial input and rejects oversized selections', () => {
  const size = 100_000;
  const units = ['a-', '-', '<a ', '<', '<<<', '```', '``` ', '=', '&', '?a', '.', 'aaaaaaaa.', 'Bearer ', 'sk-', ' ',
    '-----BEGIN A B-----\n', '-----BEGIN PGP A-----\n', 'NotBefore="'];
  for (const unit of units) {
    const body = unit.repeat(Math.floor(size / unit.length));
    for (const input of [`${body}!`, `a${body}!`, `saml <Response ${body}`, `<<<${body}`]) {
      const start = process.hrtime.bigint();
      smartDetectAndDecode.run(input, smartContext);
      const ms = Number(process.hrtime.bigint() - start) / 1e6;
      // Quadratic scans take well over 10 s here; linear ones take milliseconds.
      assert.ok(ms < 3000, `${JSON.stringify(unit)} took ${ms.toFixed(0)} ms`);
    }
  }
  assert.throws(() => smartDetectAndDecode.run('a'.repeat(1_000_001), smartContext), /too large/);
});
