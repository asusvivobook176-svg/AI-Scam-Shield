import type { NextFunction, Request, Response } from 'express';
import multer from 'multer';
import { ZodError } from 'zod';

export class HttpError extends Error {
  statusCode: number;
  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

export function errorHandler(err: unknown, _req: Request, res: Response, _next: NextFunction): void {
  if (err instanceof ZodError) {
    res.status(400).json({
      error: 'Validation failed.',
      details: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    });
    return;
  }

  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      res.status(413).json({ error: 'Uploaded screenshot exceeds the 5 MB maximum file size limit.' });
      return;
    }
    res.status(400).json({ error: `File upload rejected: ${err.message}` });
    return;
  }

  if (err instanceof HttpError) {
    res.status(err.statusCode).json({ error: err.message });
    return;
  }

  const message = err instanceof Error ? err.message : 'Internal server error.';
  if (message.includes('API_KEY_INVALID') || message.includes('PERMISSION_DENIED') || message.includes('GEMINI_API_KEY')) {
    res.status(503).json({ error: 'AI analysis service requires a valid server-side GEMINI_API_KEY in Settings > Secrets.' });
    return;
  }
  if (message.includes('RESOURCE_EXHAUSTED') || message.includes('429')) {
    res.status(429).json({ error: 'Upstream AI quota temporarily reached. Please retry shortly.' });
    return;
  }
  if (message.includes('SSRF protection') || message.includes('blocked') || message.includes('permitted')) {
    res.status(400).json({ error: message });
    return;
  }

  console.error('Unhandled API error:', err instanceof Error ? err.message : 'Unknown');
  res.status(500).json({ error: message || 'An unexpected error occurred while processing your request.' });
}
