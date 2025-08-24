// Rate limiting
const formRateLimits = new Map();

function checkFormRateLimit(ip, maxRequests = 3, windowMs = 60000) {
  const now = Date.now();
  const windowStart = Math.floor(now / windowMs);
  const key = `${ip}-${windowStart}`;
  
  // Cleanup
  for (const [k] of formRateLimits) {
    const [, ts] = k.split('-');
    if (windowStart - parseInt(ts) > 1) formRateLimits.delete(k);
  }
  
  const count = formRateLimits.get(key) || 0;
  if (count >= maxRequests) return false;
  formRateLimits.set(key, count + 1);
  return true;
}

// Prosta sanityzacja HTML
function sanitizeHTML(str) {
  if (!str) return '';
  return str
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;')
    .replace(/\//g, '&#x2F;')
    .trim();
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
  
  // Sprawdź Content-Type
  const contentType = event.headers['content-type'] || '';
  if (!contentType.includes('application/json')) {
    return { 
      statusCode: 415, 
      body: 'Unsupported Media Type. Use application/json' 
    };
  }
  
  // Rate limiting
  const ip = event.headers['x-forwarded-for']?.split(',')[0] || 
             event.headers['client-ip'] || 
             'unknown';
  
  if (!checkFormRateLimit(ip)) {
    console.warn(`[FORM_RATE_LIMIT] Too many submissions from ${ip}`);
    return { 
      statusCode: 429,
      headers: { 'Retry-After': '60' },
      body: 'Too many submissions. Please wait 1 minute.' 
    };
  }
  
  try {
    const data = JSON.parse(event.body || '{}');
    
    // Honeypot check (pole bot-field powinno być puste)
    if (data['bot-field']) {
      console.warn('[FORM_HONEYPOT] Bot detected:', ip);
      // Zwracamy sukces, żeby bot myślał że się udało
      return { statusCode: 200, body: 'OK' };
    }
    
    // Walidacja i sanityzacja
    const email = (data.email || '').trim().toLowerCase();
    const name = sanitizeHTML(data.name || '');
    const phone = sanitizeHTML(data.phone || '');
    const message = sanitizeHTML(data.message || '');
    const service = sanitizeHTML(data.service || '');
    
    // Walidacja email (rozszerzona)
    const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    if (!emailRegex.test(email)) {
      return { statusCode: 400, body: 'Invalid email address' };
    }
    
    // Blokuj podejrzane domeny (tymczasowe emaile)
    const blockedDomains = ['tempmail.com', 'guerrillamail.com', '10minutemail.com'];
    const domain = email.split('@')[1];
    if (blockedDomains.includes(domain)) {
      return { statusCode: 400, body: 'Temporary email addresses not allowed' };
    }
    
    // Walidacja imienia (min 2 znaki)
    if (name.length < 2) {
      return { statusCode: 400, body: 'Name too short' };
    }
    
    // Walidacja telefonu (opcjonalny, ale jeśli jest to sprawdź)
    if (phone) {
      const phoneRegex = /^[\d\s\-\+\(\)]{7,20}$/;
      if (!phoneRegex.test(phone)) {
        return { statusCode: 400, body: 'Invalid phone number' };
      }
    }
    
    // Walidacja wiadomości (min 5 znaków, max 1000)
    if (message.length < 5) {
      return { statusCode: 400, body: 'Message too short (min 5 characters)' };
    }
    if (message.length > 1000) {
      return { statusCode: 400, body: 'Message too long (max 1000 characters)' };
    }
    
    // Sprawdź spam patterns
    const spamPatterns = [
      /viagra/i,
      /casino/i,
      /\b(click here|buy now|limited offer)\b/i,
      /https?:\/\/bit\.ly/i,
      /[\u0400-\u04FF]{20,}/  // Długie ciągi cyrylicy (często spam)
    ];
    
    const combinedText = `${name} ${message}`;
    for (const pattern of spamPatterns) {
      if (pattern.test(combinedText)) {
        console.warn('[FORM_SPAM] Spam detected:', { ip, pattern: pattern.toString() });
        return { statusCode: 400, body: 'Message rejected' };
      }
    }
    
    // Sprawdź reCAPTCHA token (jeśli dostępny)
    if (data['recaptcha-token']) {
      // TODO: Weryfikuj token z Google reCAPTCHA API
      // const isValid = await verifyRecaptcha(data['recaptcha-token']);
      // if (!isValid) {
      //   return { statusCode: 400, body: 'reCAPTCHA verification failed' };
      // }
    }
    
    // Log zgłoszenia (bez wrażliwych danych)
    const logEntry = {
      timestamp: new Date().toISOString(),
      ip: ip,
      email: email.replace(/^(.{3}).*@/, '$1***@'), // Maskuj email
      service: service || 'not specified',
      messageLength: message.length,
      hasPhone: !!phone
    };
    
    console.log('[FORM_SUBMISSION]', JSON.stringify(logEntry));
    
    // TODO: Wyślij email z formularza
    // await sendNotificationEmail({
    //   to: 'kontakt.twojbiznesnamapie@gmail.com',
    //   from: email,
    //   subject: `Nowe zgłoszenie: ${service || 'Formularz kontaktowy'}`,
    //   body: { name, email, phone, service, message }
    // });
    
    // TODO: Zapisz lead w bazie danych
    // await saveLead({ name, email, phone, service, message, ip, timestamp: new Date() });
    
    return { 
      statusCode: 200,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store'
      },
      body: JSON.stringify({ 
        status: 'success',
        message: 'Form submitted successfully'
      })
    };
    
  } catch(error) {
    console.error('[FORM_ERROR]', error);
    
    // Nie ujawniaj szczegółów błędu
    return { 
      statusCode: 500, 
      body: 'An error occurred. Please try again later.' 
    };
  }
};