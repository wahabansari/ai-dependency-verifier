import { createPublicKey, verify } from 'node:crypto';
import type { Dist, RegistryKeys } from '../registry/metadata.js';

export type SignatureState = 'VERIFIED' | 'INVALID' | 'NOT_AVAILABLE' | 'UNKNOWN';
export type ProvenanceState = 'PRESENT_NOT_VERIFIED' | 'NOT_AVAILABLE';

export interface SignatureResult {
  state: SignatureState;
  detail: string;
  keyid?: string;
}

/**
 * Verify the npm registry signature: ECDSA-SHA256 over `${name}@${version}:${integrity}`
 * with the registry's published signing keys (same scheme as `npm audit signatures`).
 */
export function verifyRegistrySignature(
  name: string,
  version: string,
  dist: Dist | undefined,
  keys: RegistryKeys | undefined,
): SignatureResult {
  const sigs = dist?.signatures ?? [];
  if (sigs.length === 0)
    return {
      state: 'NOT_AVAILABLE',
      detail: 'The registry metadata carries no signatures for this version.',
    };
  if (!dist?.integrity)
    return { state: 'UNKNOWN', detail: 'No integrity value to verify the signature against.' };
  if (!keys) return { state: 'UNKNOWN', detail: 'Registry signing keys could not be retrieved.' };
  const message = Buffer.from(`${name}@${version}:${dist.integrity}`);
  let sawKnownKey = false;
  for (const s of sigs) {
    const key = keys.find((k) => k.keyid === s.keyid);
    if (!key) continue;
    sawKnownKey = true;
    try {
      const pub = createPublicKey({ key: Buffer.from(key.key, 'base64'), format: 'der', type: 'spki' });
      if (verify('sha256', message, pub, Buffer.from(s.sig, 'base64'))) {
        return { state: 'VERIFIED', keyid: s.keyid, detail: `ECDSA signature valid for key ${s.keyid}.` };
      }
    } catch {
      /* try next signature */
    }
  }
  if (sawKnownKey)
    return { state: 'INVALID', detail: 'A signature from a known registry key did not verify.' };
  return { state: 'UNKNOWN', detail: "The signing key id is not among the registry's published keys." };
}

export interface ProvenanceResult {
  state: ProvenanceState;
  detail: string;
  url?: string;
  predicateType?: string;
}

/** Reports whether an attestation is advertised. It does NOT verify the Sigstore bundle. */
export function inspectProvenance(dist: Dist | undefined): ProvenanceResult {
  const att = dist?.attestations;
  if (!att?.url)
    return { state: 'NOT_AVAILABLE', detail: 'No provenance attestation is advertised for this version.' };
  return {
    state: 'PRESENT_NOT_VERIFIED',
    detail:
      'An attestation is advertised by the registry; its Sigstore bundle was not cryptographically verified by this tool.',
    url: att.url,
    ...(att.provenance?.predicateType ? { predicateType: att.provenance.predicateType } : {}),
  };
}
