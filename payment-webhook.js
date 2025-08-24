const crypto = require('crypto');

// Prosta pamięć dla idempotency (w produkcji użyj bazy danych)
const processedPayments = new Set();

// Rate limiting dla webhooków
const webhookRateLimits = new Map();

function checkWebhookRateLimit(paymentId, maxAttempts = 10, windowMs = 60000) {
  const now = Date.now();
  const windowStart = Math.floor(now / windowMs);
  const key = `${paymentId}-${windowStart}`;
  
  // Cleanup
  for (const [k] of webhookRateLimits) {
    const [, ts] = k.split('-');
    if (windowStart - parseInt(ts) > 1) webhookRateLimits.delete(k);
  }
  
  const count = webhookRateLimits.get(key) || 0;
  if (count >= maxAttempts) return false;
  webhookRateLimits.set(key, count + 1);
  return true;
}

exports.handler = async (event) => {
  // Tylko POST
  if (event.httpMethod !== 'POST') {
    return { 
      statusCode: 405, 
      headers: { 'Allow': 'POST' },
      body: 'Method Not Allowed' 
    };
  }
  
  // Sprawdź nagłówek Content-Type
  const contentType = event.headers['content-type'] || '';
  if (!contentType.includes('application/json')) {
    return { statusCode: 415, body: 'Unsupported Media Type' };
  }
  
  // Pobierz podpis
  const signature = event.headers['signature'] || 
                   event.headers['Signature'] || 
                   event.headers['x-signature'] || '';
  
  const body = event.body || '';
  
  // Sprawdź czy mamy secret key
  if (!process.env.PAYNOW_SECRET_KEY) {
    console.error('[WEBHOOK_ERROR] Missing PAYNOW_SECRET_KEY');
    return { statusCode: 503, body: 'Service unavailable' };
  }
  
  // Weryfikacja podpisu HMAC (timing-safe)
  const expectedSignature = crypto
    .createHmac('sha256', process.env.PAYNOW_SECRET_KEY)
    .update(body)
    .digest('hex');
  
  const sigBuffer = Buffer.from(signature, 'hex');
  const expectedBuffer = Buffer.from(expectedSignature, 'hex');
  
  // Timing-safe comparison
  if (sigBuffer.length !== expectedBuffer.length || 
      !crypto.timingSafeEqual(sigBuffer, expectedBuffer)) {
    console.warn('[WEBHOOK_AUTH] Invalid signature from IP:', 
                 event.headers['x-forwarded-for'] || 'unknown');
    return { statusCode: 401, body: 'Unauthorized' };
  }
  
  try {
    // Parse webhook data
    const webhookData = JSON.parse(body);
    
    // Walidacja wymaganych pól
    if (!webhookData.paymentId || !webhookData.status) {
      return { statusCode: 400, body: 'Missing required fields' };
    }
    
    // Walidacja statusu
    const validStatuses = ['NEW', 'PENDING', 'CONFIRMED', 'REJECTED', 'ERROR', 'EXPIRED'];
    if (!validStatuses.includes(webhookData.status)) {
      return { statusCode: 400, body: 'Invalid payment status' };
    }
    
    // Rate limiting per payment
    if (!checkWebhookRateLimit(webhookData.paymentId)) {
      console.warn(`[WEBHOOK_RATE_LIMIT] Too many webhooks for payment ${webhookData.paymentId}`);
      return { statusCode: 429, body: 'Too many requests' };
    }
    
    // Idempotency check
    const idempotencyKey = `${webhookData.paymentId}-${webhookData.status}`;
    if (processedPayments.has(idempotencyKey)) {
      console.log(`[WEBHOOK_IDEMPOTENT] Already processed: ${idempotencyKey}`);
      return { statusCode: 200, body: 'Already processed' };
    }
    
    // Oznacz jako przetworzony
    processedPayments.add(idempotencyKey);
    
    // Cleanup starych kluczy (zachowaj tylko ostatnie 1000)
    if (processedPayments.size > 1000) {
      const keysToDelete = Array.from(processedPayments).slice(0, 100);
      keysToDelete.forEach(key => processedPayments.delete(key));
    }
    
    // Log zdarzenia (bez danych wrażliwych)
    const logEntry = {
      timestamp: new Date().toISOString(),
      paymentId: webhookData.paymentId,
      status: webhookData.status,
      amount: webhookData.amount,
      currency: webhookData.currency,
      externalId: webhookData.externalId,
      modifiedAt: webhookData.modifiedAt,
      ip: event.headers['x-forwarded-for']?.split(',')[0] || 'unknown'
    };
    
    console.log('[WEBHOOK_RECEIVED]', JSON.stringify(logEntry));
    
    // TODO: Zaktualizuj status w bazie danych
    // await updatePaymentStatus(webhookData.paymentId, webhookData.status);
    
    // TODO: Wyślij email potwierdzający (dla CONFIRMED)
    if (webhookData.status === 'CONFIRMED') {
      console.log('[PAYMENT_CONFIRMED]', {
        paymentId: webhookData.paymentId,
        amount: webhookData.amount,
        buyer: webhookData.buyer?.email || 'unknown'
      });
      // await sendConfirmationEmail(webhookData);
    }
    
    // TODO: Obsłuż błędne płatności
    if (webhookData.status === 'REJECTED' || webhookData.status === 'ERROR') {
      console.warn('[PAYMENT_FAILED]', {
        paymentId: webhookData.paymentId,
        status: webhookData.status,
        errorCode: webhookData.errorCode
      });
      // await handleFailedPayment(webhookData);
    }
    
    // Zwróć sukces
    return { 
      statusCode: 200,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store'
      },
      body: JSON.stringify({ status: 'ok', processed: true })
    };
    
  } catch (error) {
    console.error('[WEBHOOK_ERROR]', error);
    
    // Nie ujawniaj szczegółów błędu
    return { 
      statusCode: 500, 
      body: 'Internal server error' 
    };
  }
};