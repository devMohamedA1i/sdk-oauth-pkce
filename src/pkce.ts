import { createHash, randomBytes } from 'node:crypto';

export function generateCodeVerifier(byteLength = 32): string {
  return randomBytes(byteLength).toString('base64url');
}

export function computeCodeChallenge(verifier: string, method: 'S256' | 'plain' = 'S256'): string {
  if (method === 'plain') return verifier;
  return createHash('sha256').update(verifier).digest('base64url');
}

export function generateState(byteLength = 16): string {
  return randomBytes(byteLength).toString('base64url');
}

export function verifyState(expected: string, actual: string | null | undefined): boolean {
  if (!actual) return false;
  if (expected.length !== actual.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i += 1) {
    diff |= expected.charCodeAt(i) ^ actual.charCodeAt(i);
  }
  return diff === 0;
}

export interface PkcePair {
  verifier: string;
  challenge: string;
  method: 'S256';
}

export function createPkcePair(byteLength = 32): PkcePair {
  const verifier = generateCodeVerifier(byteLength);
  return { verifier, challenge: computeCodeChallenge(verifier), method: 'S256' };
}

export function buildAuthorizationUrl(base: string, params: {
  clientId: string;
  redirectUri: string;
  scope?: string;
  state: string;
  challenge: string;
  extra?: Record<string, string>;
}): string {
  const url = new URL(base);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  if (params.scope) url.searchParams.set('scope', params.scope);
  url.searchParams.set('state', params.state);
  url.searchParams.set('code_challenge', params.challenge);
  url.searchParams.set('code_challenge_method', 'S256');
  for (const [k, v] of Object.entries(params.extra ?? {})) {
    url.searchParams.set(k, v);
  }
  return url.toString();
}

export class RefreshLock {
  private inflight: Promise<never> | null = null;

  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.inflight) return this.inflight as unknown as Promise<T>;
    this.inflight = fn() as Promise<never>;
    try {
      return await this.inflight;
    } finally {
      this.inflight = null;
    }
  }

  get busy(): boolean {
    return this.inflight !== null;
  }
}
