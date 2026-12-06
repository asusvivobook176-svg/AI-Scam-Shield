import type { NextFunction, Request, Response } from 'express';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getAuth, type DecodedIdToken } from 'firebase-admin/auth';
import firebaseConfig from '../../../firebase-applet-config.json' with { type: 'json' };

if (!getApps().length) {
  initializeApp({
    projectId: firebaseConfig.projectId,
  });
}

export const adminAuth = getAuth();

export const DEMO_OFFLINE_TOKEN = 'demo-offline-token';
export const DEMO_UID = 'demo_evaluator';

export function isDemoModeEnabled(): boolean {
  return process.env.DEMO_MODE === 'true';
}

export interface AuthenticatedRequest extends Request {
  user?: DecodedIdToken;
  idToken?: string;
}

export async function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please sign in with Google.' });
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Authentication token is empty.' });
    return;
  }

  if (isDemoModeEnabled() && token === DEMO_OFFLINE_TOKEN) {
    const nowSeconds = Math.floor(Date.now() / 1000);
    req.user = {
      aud: firebaseConfig.projectId,
      auth_time: nowSeconds,
      exp: nowSeconds + 3600,
      iat: nowSeconds,
      iss: `https://securetoken.google.com/${firebaseConfig.projectId}`,
      sub: DEMO_UID,
      uid: DEMO_UID,
      email: 'demo@aiscamshield.local',
      email_verified: true,
      name: 'Demo Evaluator',
      firebase: {
        identities: {},
        sign_in_provider: 'custom',
      },
    };
    req.idToken = token;
    next();
    return;
  }

  try {
    const decoded = await adminAuth.verifyIdToken(token);
    if (!decoded.email_verified) {
      res.status(403).json({ error: 'Verified email address is required.' });
      return;
    }
    req.user = decoded;
    req.idToken = token;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired authentication session. Please sign in again.' });
  }
}
