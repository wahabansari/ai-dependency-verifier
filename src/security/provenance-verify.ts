/**
 * Cryptographic verification of npm provenance: the Sigstore bundle (Fulcio certificate, Rekor log,
 * signature) plus the link between the signed subject and the tarball integrity.
 */
const SLSA = 'https://slsa.dev/provenance/';

export interface Signer {
  identity?: { subjectAlternativeName?: string; extensions?: { issuer?: string } };
}
export type BundleVerifier = (bundle: unknown) => Promise<Signer>;

export type ProvenanceVerdict =
  { state: 'VERIFIED'; identity: string; issuer: string } | { state: 'INVALID' | 'UNKNOWN'; detail: string };

export const sigstoreVerifier =
  (tufCachePath: string): BundleVerifier =>
  async (bundle) => {
    const { verify } = await import('sigstore');
    return verify(bundle as Parameters<typeof verify>[0], { tufCachePath });
  };

export function npmPurl(name: string, version: string): string {
  return `pkg:npm/${name.replace(/^@/, '%40')}@${version}`;
}

interface Attestation {
  predicateType?: string;
  bundle?: { dsseEnvelope?: { payload?: string } };
}

export async function verifyProvenance(
  document: unknown,
  name: string,
  version: string,
  integrity: string | undefined,
  verifier: BundleVerifier,
): Promise<ProvenanceVerdict> {
  const list = (document as { attestations?: Attestation[] } | null)?.attestations;
  const att = Array.isArray(list) ? list.find((a) => a.predicateType?.startsWith(SLSA)) : undefined;
  const payload = att?.bundle?.dsseEnvelope?.payload;
  if (!att || !payload) return { state: 'UNKNOWN', detail: 'No SLSA provenance bundle was returned.' };
  const sha512 = /(?:^|\s)sha512-([A-Za-z0-9+/=]+)/.exec(integrity ?? '')?.[1];
  if (!sha512) return { state: 'UNKNOWN', detail: 'No sha512 integrity to compare the attestation with.' };

  let signer: Signer;
  try {
    signer = await verifier(att.bundle);
  } catch (err) {
    const kind = err instanceof Error ? err.name : '';
    const message = err instanceof Error ? err.message : String(err);
    // Only a definite cryptographic/policy failure is INVALID; trust-root or network trouble is UNKNOWN.
    return /^(VerificationError|PolicyError|SignatureError)$/.test(kind)
      ? { state: 'INVALID', detail: `Sigstore verification failed: ${message}` }
      : { state: 'UNKNOWN', detail: `Sigstore verification could not run: ${message}` };
  }

  // Read the subject only after the signature over this payload has been verified.
  let subjects: { name?: string; digest?: { sha512?: string } }[];
  try {
    const statement = JSON.parse(Buffer.from(payload, 'base64').toString('utf8')) as {
      subject?: typeof subjects;
    };
    subjects = statement.subject ?? [];
  } catch {
    return { state: 'INVALID', detail: 'The signed statement is not valid JSON.' };
  }
  const expected = Buffer.from(sha512, 'base64').toString('hex');
  const match = subjects.some((s) => s.name === npmPurl(name, version) && s.digest?.sha512 === expected);
  if (!match)
    return {
      state: 'INVALID',
      detail: 'The signed subject does not match this package version and tarball integrity.',
    };
  return {
    state: 'VERIFIED',
    identity: signer.identity?.subjectAlternativeName ?? '(not reported)',
    issuer: signer.identity?.extensions?.issuer ?? '(not reported)',
  };
}
