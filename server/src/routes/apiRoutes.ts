import { Router } from 'express';
import multer from 'multer';
import {
  handleAssistantChat,
  handleDashboardStats,
  handleDeleteScan,
  handleEmailScan,
  handleGetScan,
  handleHealth,
  handleListFeedback,
  handleListScans,
  handleMessageScan,
  handleMlEvaluation,
  handleScreenshotScan,
  handleSubmitFeedback,
  handleTestDiagnostics,
  handleThreatIntelligence,
  handleUrlScan,
} from '../controllers/scanController.ts';
import { requireAuth } from '../middleware/auth.ts';
import { HttpError } from '../middleware/errorHandler.ts';
import { assistantRateLimiter, generalApiRateLimiter, scanRateLimiter } from '../middleware/rateLimiter.ts';

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 5 * 1024 * 1024, // 5 MB max
    files: 1,
  },
  fileFilter: (_req, file, cb) => {
    if (file.mimetype === 'image/png' || file.mimetype === 'image/jpeg' || file.mimetype === 'image/jpg') {
      cb(null, true);
    } else {
      cb(new HttpError(400, 'Only PNG, JPG, and JPEG images are permitted.'));
    }
  },
});

const router = Router();

router.use(generalApiRateLimiter);

router.get('/health', handleHealth);
router.get('/ml-evaluation', handleMlEvaluation);
router.get('/diagnostics/tests', handleTestDiagnostics);

router.post('/scan/message', requireAuth, scanRateLimiter, handleMessageScan);
router.post('/scan/url', requireAuth, scanRateLimiter, handleUrlScan);
router.post('/scan/email', requireAuth, scanRateLimiter, handleEmailScan);
router.post('/scan/screenshot', requireAuth, scanRateLimiter, upload.single('screenshot'), handleScreenshotScan);

router.post('/assistant/chat', requireAuth, assistantRateLimiter, handleAssistantChat);

router.get('/scans', requireAuth, handleListScans);
router.get('/scans/:id', requireAuth, handleGetScan);
router.delete('/scans/:id', requireAuth, handleDeleteScan);
router.get('/dashboard/stats', requireAuth, handleDashboardStats);
router.get('/threat-intelligence', requireAuth, handleThreatIntelligence);

router.get('/feedback', requireAuth, handleListFeedback);
router.post('/feedback', requireAuth, handleSubmitFeedback);

export default router;
