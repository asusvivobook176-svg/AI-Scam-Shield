import type { EvaluationMetrics } from '../../ml/evaluation/evaluate';
import type {
  DetectionFeedbackRecord,
  FeedbackVerdict,
  HealthMonitorResponse,
  RegionCode,
  RiskLevel,
  ScamAnalysisResponse,
  ScanInputType,
  SupportedLanguage,
  TestCoverageDashboardResponse,
} from '../types/scam';

async function handleJsonResponse<T>(res: Response): Promise<T> {
  const payload = (await res.json().catch(() => ({}))) as { error?: string } & T;
  if (!res.ok) {
    throw new Error(payload.error || `Request failed with HTTP ${res.status}`);
  }
  return payload;
}

export async function scanMessageApi(
  idToken: string,
  body: {
    text: string;
    contextType: 'sms' | 'whatsapp' | 'job_offer' | 'shopping' | 'payment' | 'general';
    language: SupportedLanguage;
    redactSensitive: boolean;
  }
): Promise<ScamAnalysisResponse> {
  const res = await fetch('/api/scan/message', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify(body),
  });
  return handleJsonResponse<ScamAnalysisResponse>(res);
}

export async function scanUrlApi(
  idToken: string,
  body: {
    url: string;
    language: SupportedLanguage;
    checkExternalReputation: boolean;
  }
): Promise<ScamAnalysisResponse> {
  const res = await fetch('/api/scan/url', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify(body),
  });
  return handleJsonResponse<ScamAnalysisResponse>(res);
}

export async function scanEmailApi(
  idToken: string,
  body: {
    subject: string;
    senderEmail: string;
    senderName: string;
    body: string;
    attachmentNames: string[];
    language: SupportedLanguage;
    redactSensitive: boolean;
  }
): Promise<ScamAnalysisResponse> {
  const res = await fetch('/api/scan/email', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify(body),
  });
  return handleJsonResponse<ScamAnalysisResponse>(res);
}

export async function scanScreenshotApi(
  idToken: string,
  file: File,
  language: SupportedLanguage,
  redactSensitive: boolean
): Promise<ScamAnalysisResponse> {
  const form = new FormData();
  form.append('screenshot', file);
  form.append('language', language);
  form.append('redactSensitive', String(redactSensitive));

  const res = await fetch('/api/scan/screenshot', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${idToken}`,
    },
    body: form,
  });
  return handleJsonResponse<ScamAnalysisResponse>(res);
}

export async function sendAssistantMessageApi(
  idToken: string,
  body: {
    message: string;
    history: Array<{ role: 'user' | 'assistant'; content: string }>;
    language: SupportedLanguage;
    region: RegionCode;
    attachedScanSummary?: string;
  }
): Promise<{ reply: string; language: SupportedLanguage }> {
  const res = await fetch('/api/assistant/chat', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify(body),
  });
  return handleJsonResponse<{ reply: string; language: SupportedLanguage }>(res);
}

export async function fetchMlEvaluationApi(): Promise<EvaluationMetrics> {
  const res = await fetch('/api/ml-evaluation');
  return handleJsonResponse<EvaluationMetrics>(res);
}

export async function fetchHealthApi(): Promise<HealthMonitorResponse> {
  const res = await fetch('/api/health');
  return handleJsonResponse<HealthMonitorResponse>(res);
}

export async function fetchTestDiagnosticsApi(): Promise<TestCoverageDashboardResponse> {
  const res = await fetch('/api/diagnostics/tests');
  return handleJsonResponse<TestCoverageDashboardResponse>(res);
}

export async function submitDetectionFeedbackApi(
  idToken: string,
  body: {
    scanHash: string;
    inputType: ScanInputType;
    reportedRiskLevel: RiskLevel;
    expectedVerdict: FeedbackVerdict;
    notes: string;
    samplePreview?: string;
  }
): Promise<{ feedback: DetectionFeedbackRecord }> {
  const res = await fetch('/api/feedback', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify(body),
  });
  return handleJsonResponse<{ feedback: DetectionFeedbackRecord }>(res);
}

export async function fetchUserFeedbackApi(idToken: string): Promise<{ feedback: DetectionFeedbackRecord[] }> {
  const res = await fetch('/api/feedback', {
    headers: {
      Authorization: `Bearer ${idToken}`,
    },
  });
  return handleJsonResponse<{ feedback: DetectionFeedbackRecord[] }>(res);
}
