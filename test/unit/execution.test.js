'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const vscode = require('vscode');
const { executeOperation } = require('../../dist/commands/execution');
const { smartDetectAndDecode } = require('../../dist/smart/operations');
const aes = require('../../dist/aes/operations');
const encoders = require('../../dist/encoders/operations');
const hash = require('../../dist/hash/operations');
const jwt = require('../../dist/jwt/operations');
const utils = require('../../dist/utils/operations');

function openEditor(text) {
  vscode.__reset();
  const editor = {
    text,
    selection: { isEmpty: text.length === 0 },
    document: { getText: () => editor.text },
    edit: async (callback) => {
      callback({ replace: (_selection, value) => { editor.text = value; }, insert: (_position, value) => { editor.text += value; } });
      return true;
    }
  };
  vscode.window.activeTextEditor = editor;
  return editor;
}

test.afterEach(() => {
  vscode.window.activeTextEditor = undefined;
});

test('Results replace the selection by default', async () => {
  const editor = openEditor('abc');
  await executeOperation(encoders.hexEncode, 'test');
  assert.equal(editor.text, '616263');
  assert.equal(vscode.__state.infoMessages.length, 1);
});

test('Cancelling any prompt is silent and leaves the editor unchanged', async () => {
  for (const operation of [aes.aesCbcEncrypt, aes.aesCbcDecrypt, aes.aesGcmEncrypt, aes.aesGcmDecrypt, hash.hmacSha256, utils.randomHex, utils.randomBase64]) {
    const editor = openEditor('text');
    await executeOperation(operation, 'test');
    assert.equal(editor.text, 'text', operation.id);
    const { errorMessages, warningMessages, infoMessages } = vscode.__state;
    assert.deepEqual([...errorMessages, ...warningMessages, ...infoMessages], [], operation.id);
  }
});

test('Real failures are still reported', async () => {
  const editor = openEditor('zz');
  await executeOperation(encoders.hexDecode, 'test');
  assert.equal(editor.text, 'zz');
  assert.match(vscode.__state.errorMessages[0], /Malformed hex/);
});

test('Decode JWT does not overwrite the token', async () => {
  const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const token = `${part({ alg: 'HS256' })}.${part({ sub: 'a' })}.sig`;
  const editor = openEditor(token);
  await executeOperation(jwt.jwtDecode, 'test');
  assert.equal(editor.text, token);
  assert.deepEqual(vscode.__state.errorMessages, []);
});

test('Smart Detect honours showLowConfidence and includeReasons', () => {
  // Printable hex: a strong Hex Decode match and a weaker hash-like match.
  const input = Buffer.from('sixteen letters!').toString('hex');
  const html = (smartDecodeShowLowConfidence, smartDecodeIncludeReasons) => smartDetectAndDecode.run(input, {
    commandId: 'test',
    settings: { smartDecodeMinimumConfidence: 70, smartDecodeMaxCandidates: 8, smartDecodeShowLowConfidence, smartDecodeIncludeReasons }
  }).html;

  assert.match(html(false, true), /Looks like: Hex Decode/);
  assert.doesNotMatch(html(false, true), /Hash-like/);
  assert.match(html(true, true), /Looks like: Hex Decode[\s\S]*Hash-like/);
  assert.match(html(true, true), /Why this was detected/);
  assert.doesNotMatch(html(true, false), /Why this was detected/);
});
