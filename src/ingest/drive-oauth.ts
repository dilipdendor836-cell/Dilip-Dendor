/**
 * Client-side Google Drive OAuth 2.0 helper (`src/ingest/drive-oauth.ts`)
 *
 * Lazily loads Google Identity Services (`https://accounts.google.com/gsi/client`)
 * only when the user explicitly clicks "Connect Google Drive", keeping initial
 * page loads 100% offline/zero-external-request.
 *
 * Stores the short-lived OAuth access token strictly in memory (never localStorage).
 */

import type { DriveFolderListing, DriveOAuthConfig } from '../../contracts/index.js';
import { raceWithAbort } from './ingest-controller.js';

interface GoogleTokenResponse {
  access_token?: string;
  expires_in?: number;
  scope?: string;
  error?: string;
  error_description?: string;
}

interface GoogleTokenClient {
  requestAccessToken(overrideConfig?: { prompt?: string }): void;
}

interface GoogleAccountsOAuth2 {
  initTokenClient(config: {
    client_id: string;
    scope: string;
    callback: (response: GoogleTokenResponse) => void;
    error_callback?: (error: { type?: string; message?: string }) => void;
  }): GoogleTokenClient;
  revoke(token: string, done?: () => void): void;
}

interface GoogleGlobal {
  accounts?: {
    oauth2?: GoogleAccountsOAuth2;
  };
}

function getGoogleGlobal(): GoogleGlobal | undefined {
  return (window as unknown as { google?: GoogleGlobal }).google;
}

let cachedConfig: DriveOAuthConfig | null = null;
let cachedToken: string | null = null;
let cachedTokenExpiresAt = 0;
let gsiLoadPromise: Promise<void> | null = null;

const GSI_SCRIPT_URL = 'https://accounts.google.com/gsi/client';

function loadGsiScript(): Promise<void> {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return Promise.reject(new Error('Google Drive sign-in is only available in a browser.'));
  }
  if (getGoogleGlobal()?.accounts?.oauth2) {
    return Promise.resolve();
  }
  if (gsiLoadPromise) {
    return gsiLoadPromise;
  }

  gsiLoadPromise = new Promise<void>((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(`script[src="${GSI_SCRIPT_URL}"]`);
    if (existing) {
      existing.addEventListener('load', () => resolve(), { once: true });
      existing.addEventListener(
        'error',
        () => {
          gsiLoadPromise = null;
          reject(new Error('Failed to load Google Identity Services.'));
        },
        { once: true }
      );
      return;
    }

    const script = document.createElement('script');
    script.src = GSI_SCRIPT_URL;
    script.async = true;
    script.defer = true;
    script.onload = () => resolve();
    script.onerror = () => {
      gsiLoadPromise = null;
      reject(new Error('Failed to load Google Identity Services.'));
    };
    document.head.appendChild(script);
  });

  return gsiLoadPromise;
}

export async function fetchDriveOAuthConfig(): Promise<DriveOAuthConfig> {
  if (cachedConfig) {
    return cachedConfig;
  }
  const resp = await raceWithAbort(
    (signal) => fetch('api/drive/config', { method: 'GET', signal }),
    6000
  );
  if (!resp.ok) {
    throw new Error('Google Drive OAuth configuration endpoint is unavailable.');
  }
  const cfg = (await resp.json()) as DriveOAuthConfig;
  cachedConfig = cfg;
  return cfg;
}

export function getCachedDriveAccessToken(): string | null {
  if (!cachedToken) return null;
  // Treat token as expired 30 seconds early
  if (Date.now() >= cachedTokenExpiresAt - 30_000) {
    cachedToken = null;
    cachedTokenExpiresAt = 0;
    return null;
  }
  return cachedToken;
}

export function isDriveConnected(): boolean {
  return getCachedDriveAccessToken() !== null;
}

export function clearCachedDriveAccessToken(): void {
  cachedToken = null;
  cachedTokenExpiresAt = 0;
}

export async function requestDriveAccessToken(forceConsent = false): Promise<string> {
  if (!forceConsent) {
    const existing = getCachedDriveAccessToken();
    if (existing) {
      return existing;
    }
  }

  const cfg = await fetchDriveOAuthConfig();
  if (!cfg.configured || !cfg.clientId) {
    throw new Error('Google Drive OAuth client ID is not configured on this server.');
  }

  await loadGsiScript();
  const oauth2 = getGoogleGlobal()?.accounts?.oauth2;
  if (!oauth2) {
    throw new Error('Google Identity Services failed to initialize.');
  }

  return new Promise<string>((resolve, reject) => {
    const tokenClient = oauth2.initTokenClient({
      client_id: cfg.clientId!,
      scope: cfg.scope,
      callback: (response) => {
        if (response.error) {
          reject(
            new Error(
              response.error_description || `Google Drive authorization failed (${response.error}).`
            )
          );
          return;
        }
        const token = response.access_token?.trim();
        if (!token) {
          reject(new Error('Google Drive did not return an access token.'));
          return;
        }
        const expiresInSec =
          typeof response.expires_in === 'number' && response.expires_in > 0
            ? response.expires_in
            : 3600;
        cachedToken = token;
        cachedTokenExpiresAt = Date.now() + expiresInSec * 1000;
        resolve(token);
      },
      error_callback: (err) => {
        const msg = err?.message || err?.type || 'Authorization popup was closed or blocked.';
        reject(new Error(`Google Drive sign-in cancelled: ${msg}`));
      },
    });

    tokenClient.requestAccessToken({ prompt: forceConsent ? 'consent' : '' });
  });
}

export async function revokeDriveAccessToken(): Promise<void> {
  const token = cachedToken;
  clearCachedDriveAccessToken();
  if (!token) return;
  const oauth2 = getGoogleGlobal()?.accounts?.oauth2;
  if (!oauth2) return;
  await new Promise<void>((resolve) => {
    oauth2.revoke(token, () => resolve());
  });
}

export async function listMyDriveFiles(
  accessToken: string,
  options?: { folderId?: string; query?: string }
): Promise<DriveFolderListing> {
  const params = new URLSearchParams();
  if (options?.folderId) params.set('folderId', options.folderId);
  if (options?.query) params.set('q', options.query);
  const qs = params.toString();
  const url = qs ? `api/drive/files?${qs}` : 'api/drive/files';

  const resp = await raceWithAbort(
    (signal) =>
      fetch(url, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${accessToken}`,
        },
        signal,
      }),
    12000
  );

  if (!resp.ok) {
    if (resp.status === 401) {
      clearCachedDriveAccessToken();
    }
    let message = `Unable to list Google Drive files (HTTP ${resp.status}).`;
    try {
      const payload = (await resp.json()) as { error?: string };
      if (payload?.error) message = payload.error;
    } catch {
      // Ignore JSON parse error
    }
    throw new Error(message);
  }

  return (await resp.json()) as DriveFolderListing;
}
