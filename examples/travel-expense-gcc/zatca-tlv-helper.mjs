// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto';
import { importWorkspaceModule } from '../_shared/resolve-workspace.mjs';

const decisionTaac = await importWorkspaceModule('@j-tech-sa/decision-taac');

export const { isValidZatcaTin, parseZatcaPhase2TlvBase64 } = decisionTaac;

export const VALID_SYNTHETIC_ZATCA_TINS = Object.freeze([
  '300000000000003',
  '٣٠٠٠٠٠٠٠٠٠٠٠٠٠٣',
]);

export const INVALID_SYNTHETIC_ZATCA_TINS = Object.freeze([
  '400000000000001',
]);

const SECP256K1_SPKI_PREFIX = Buffer.from(
  '3056301006072a8648ce3d020106052b8104000a03420004',
  'hex',
);

function sha256Bytes(seed) {
  return createHash('sha256').update(seed).digest();
}

function makeDerSignatureBytes(seed) {
  const r = sha256Bytes(`${seed}:r`);
  const s = sha256Bytes(`${seed}:s`);
  return Buffer.concat([Buffer.from([0x30, 0x44, 0x02, 0x20]), r, Buffer.from([0x02, 0x20]), s]);
}

function makeSpkiPubkeyBytes(seed) {
  const x = sha256Bytes(`${seed}:pkx`);
  const y = sha256Bytes(`${seed}:pky`);
  return Buffer.concat([SECP256K1_SPKI_PREFIX, x, y]);
}

export function encodeZatcaTlvBuffer(entries) {
  const chunks = [];
  for (const entry of entries) {
    const val = typeof entry.value === 'string' ? Buffer.from(entry.value, 'utf8') : Buffer.from(entry.value);
    if (!Number.isInteger(entry.tag) || entry.tag < 0 || entry.tag > 255) {
      throw new RangeError(`Invalid TLV tag byte: ${entry.tag}`);
    }
    if (val.length > 255) {
      throw new RangeError(`TLV tag ${entry.tag} length ${val.length} exceeds 255 bytes`);
    }
    chunks.push(Buffer.from([entry.tag, val.length]), val);
  }
  return Buffer.concat(chunks);
}

export function encodeZatcaTlvBase64(entries) {
  return encodeZatcaTlvBuffer(entries).toString('base64');
}

export function buildZatcaPhase2Tags(options = {}) {
  const profile = options.profile ?? 'standard_b2b';
  const seed = options.seed ?? 'airlock-zatca-seed-1';
  const sellerName = options.sellerName ?? 'Riyadh Cloud Trading Co.';
  const vatTin = options.vatTin ?? '300000000000003';
  const timestampIso = options.timestampIso ?? '2026-12-17T10:30:00+03:00';
  const invoiceTotal = options.invoiceTotal ?? '1150.00';
  const vatTotal = options.vatTotal ?? '150.00';

  const entries = [
    { tag: 1, value: sellerName },
    { tag: 2, value: vatTin },
    { tag: 3, value: timestampIso },
    { tag: 4, value: invoiceTotal },
    { tag: 5, value: vatTotal },
    { tag: 6, value: options.tag6 ?? sha256Bytes(`${seed}:${vatTin}:${timestampIso}:${invoiceTotal}:${vatTotal}`) },
    { tag: 7, value: options.tag7 ?? makeDerSignatureBytes(`${seed}:sig`) },
    { tag: 8, value: options.tag8 ?? makeSpkiPubkeyBytes(`${seed}:key`) },
  ];
  if (profile === 'simplified_b2c' || options.tag9 !== undefined) {
    entries.push({ tag: 9, value: options.tag9 ?? makeDerSignatureBytes(`${seed}:ca-stamp`) });
  }
  return entries;
}

export function buildValidZatcaPhase2Tlv(options = {}) {
  const profile = options.profile ?? 'standard_b2b';
  const tlvBase64 = encodeZatcaTlvBase64(buildZatcaPhase2Tags({ ...options, profile }));
  const parsed = parseZatcaPhase2TlvBase64(tlvBase64, { invoiceType: profile });
  if (!parsed.valid || !parsed.phase2Complete) {
    throw new Error(`Invalid ZATCA Phase-2 TLV fixture: ${parsed.errors.join('; ')}`);
  }
  return { tlvBase64, profile, parsed };
}

export function buildInvalidTinZatcaTlv(vatTin = INVALID_SYNTHETIC_ZATCA_TINS[0]) {
  return encodeZatcaTlvBase64(buildZatcaPhase2Tags({ profile: 'standard_b2b', vatTin }));
}
