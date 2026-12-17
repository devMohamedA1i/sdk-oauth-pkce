import { describe, expect, it } from 'vitest';
import {
  buildAuthorizationUrl, computeCodeChallenge, createPkcePair,
  generateCodeVerifier, RefreshLock, verifyState,
} from '../src/index';

describe('PKCE', () => {
  it('matches RFC 7636 test vector', () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    expect(computeCodeChallenge(verifier)).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });

  it('generates unique verifiers and pairs', () => {
    const a = generateCodeVerifier();
    const b = generateCodeVerifier();
    expect(a).not.toBe(b);
    const pair = createPkcePair();
    expect(pair.verifier.length).toBeGreaterThanOrEqual(43);
    expect(pair.challenge).not.toBe(pair.verifier);
  });

  it('builds authorization URLs with S256', () => {
    const url = new URL(buildAuthorizationUrl('https://auth.example.test/authorize', {
      clientId: 'client-1', redirectUri: 'https://app.example.test/cb',
      state: 'xyz', challenge: 'ch',
    }));
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('state')).toBe('xyz');
  });
});

describe('state + refresh lock', () => {
  it('verifyState is exact-match', () => {
    expect(verifyState('s1', 's1')).toBe(true);
    expect(verifyState('s1', 's2')).toBe(false);
    expect(verifyState('s1', null)).toBe(false);
  });

  it('RefreshLock coalesces concurrent refreshes', async () => {
    const lock = new RefreshLock();
    let calls = 0;
    const fn = async () => { calls += 1; return 'token'; };
    const [a, b] = await Promise.all([lock.run(fn), lock.run(fn)]);
    expect(a).toBe('token');
    expect(b).toBe('token');
    expect(calls).toBe(1);
  });
});
