const crypto = require('crypto');

// Rate limiting (prosty in-memory, w produkcji użyj Redis)
const rateLimits = new Map();

function checkRateLimit(ip, maxRequests = 5, windowMs = 60000) {
  const now = Date.now();
  const windowStart = Math.floor(now / windowMs);
  const key = `${ip}-${windowStart}`;
  
  // Cleanup starych wpisów
  for (const [k] of rateLimits) {
    const [, ts] = k.split('-');
    if (windowStart - parseInt(ts) > 1) rateLimits.delete(k);
  }
  
  const count = rateLimits.get(key) || 0;
  if (count >= maxRequests) return false;
  rateLimits.set(key, count + 1);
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
  
  // Rate limiting
  const ip = event.headers['x-forwarded-for']?.split(',')[0] || 
             event.headers['client-ip'] || 
             'unknown';
  
  if (!checkRateLimit(ip)) {
    console.warn(`[RATE_LIMIT] Too many requests from ${ip}`);
    return { 
      statusCode: 429, 
      headers: { 'Retry-After': '60' },
      body: 'Too many requests. Please try again in 1 minute.' 
    };
  }
  
  try {
    const data = JSON.parse(event.body || '{}');

    // Rozszerzona walidacja server-side
    const validPackages = {
      podstawowy: 14900,
      seo: 22900,
      premium: 29900,
      social: 4999
    };
    
    // Walidacja struktury danych
    if (!data || typeof data !== 'object') {
      return { statusCode: 400, body: 'Invalid request data' };
    }
    
    // Walidacja wymaganych pól
    if (!data.amount || !data.currency || !data.externalId || !data.buyer) {
      return { statusCode: 400, body: 'Missing required fields' };
    }
    
    // Walidacja waluty (PCI DSS - tylko PLN)
    if (data.currency !== 'PLN') {
      return { statusCode: 400, body: 'Invalid currency. Only PLN accepted.' };
    }
    
    // Walidacja email (rozszerzona)
    const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    if (!emailRegex.test(data.buyer.email || '')) {
      return { statusCode: 400, body: 'Invalid email address' };
    }
    
    // Walidacja imienia i nazwiska (unicode safe)
    const nameRegex = /^[\p{L}\s'-]{2,50}$/u;
    if (!nameRegex.test(data.buyer.firstName || '') || 
        !nameRegex.test(data.buyer.lastName || '')) {
      return { statusCode: 400, body: 'Invalid buyer name' };
    }
    
    // Walidacja pakietu i kwoty
    const packageMatch = (data.description || '').match(/Pakiet:\s*(\w+)/i);
    if (!packageMatch || !validPackages[packageMatch[1]]) {
      return { statusCode: 400, body: 'Invalid package selected' };
    }
    
    const expectedAmount = validPackages[packageMatch[1]];
    if (data.amount !== expectedAmount) {
      console.error(`[PAYMENT_FRAUD] Amount mismatch: got ${data.amount}, expected ${expectedAmount}`);
      return { statusCode: 400, body: 'Invalid amount for selected package' };
    }
    
    // Sprawdź czy mamy klucze API
    if (!process.env.PAYNOW_API_KEY || !process.env.PAYNOW_SECRET_KEY) {
      console.error('[CONFIG_ERROR] Missing PayNow API credentials');
      return { statusCode: 503, body: 'Payment service temporarily unavailable' };
    }

    // Przygotuj request do PayNow
    const paymentData = {
      amount: data.amount,
      currency: data.currency,
      externalId: data.externalId,
      description: data.description,
      buyer: {
        email: data.buyer.email.toLowerCase().trim(),
        firstName: data.buyer.firstName.trim(),
        lastName: data.buyer.lastName.trim()
      },
      continueUrl: data.continueUrl || 'https://twojbiznesnamapie.pl/platnosc-sukces',
      notifyUrl: data.notifyUrl || 'https://twojbiznesnamapie.pl/.netlify/functions/payment-webhook'
    };

    const body = JSON.stringify(paymentData);
    
    // Generuj podpis HMAC-SHA256
    const signature = crypto
      .createHmac('sha256', process.env.PAYNOW_SECRET_KEY)
      .update(body)
      .digest('hex');

    // Log transakcji (bez danych wrażliwych)
    console.log('[PAYMENT_REQUEST]', {
      externalId: paymentData.externalId,
      amount: paymentData.amount,
      package: packageMatch[1],
      timestamp: new Date().toISOString(),
      ip: ip
    });

    // Wywołaj API PayNow
    const fetch = require('node-fetch');
    const response = await fetch('https://api.paynow.pl/v1/payments', {
      method: 'POST',
      headers: {
        'Api-Key': process.env.PAYNOW_API_KEY,
        'Signature': signature,
        'Content-Type': 'application/json',
        'X-Request-Id': crypto.randomBytes(16).toString('hex')
      },
      body: body,
      timeout: 10000 // 10 sekund timeout
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error('[PAYNOW_ERROR]', response.status, errorText);
      
      // Nie zwracaj szczegółów błędu użytkownikowi
      return { 
        statusCode: response.status === 400 ? 400 : 503,
        body: response.status === 400 
          ? 'Invalid payment data' 
          : 'Payment service temporarily unavailable'
      };
    }

    const result = await response.json();
    
    // Zwróć tylko niezbędne dane (PCI DSS compliance)
    return {
      statusCode: 200,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store, no-cache, must-revalidate',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY'
      },
      body: JSON.stringify({ 
        redirectUrl: result.redirectUrl,
        paymentId: result.paymentId,
        status: 'created'
      })
    };
  } catch (error) {
    console.error('[PAYMENT_ERROR]', error);
    
    // Nie ujawniaj szczegółów błędu
    return { 
      statusCode: 500, 
      body: 'Payment processing failed. Please try again later.' 
    };
  }
};