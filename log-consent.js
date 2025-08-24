exports.handler = async (event) => {
  // Tylko POST
  if (event.httpMethod !== 'POST') {
    return { 
      statusCode: 405, 
      headers: { 'Allow': 'POST' },
      body: 'Method Not Allowed' 
    };
  }
  
  try {
    const data = JSON.parse(event.body || '{}');
    
    // Walidacja danych
    if (!data.consents || typeof data.consents !== 'object') {
      return { statusCode: 400, body: 'Invalid consent data' };
    }
    
    // Przygotuj log zgody zgodny z RODO
    const consentLog = {
      timestamp: new Date().toISOString(),
      ip: event.headers['x-forwarded-for']?.split(',')[0] || 
          event.headers['client-ip'] || 
          'unknown',
      userAgent: event.headers['user-agent'] || 'unknown',
      referer: event.headers['referer'] || 'direct',
      consents: {
        necessary: data.consents.necessary || true, // zawsze true
        analytics: data.consents.analytics || false,
        marketing: data.consents.marketing || false,
        functional: data.consents.functional || false
      },
      version: data.version || '2.0',
      action: data.action || 'update', // update/accept/reject
      sessionId: event.headers['x-session-id'] || generateSessionId()
    };
    
    // Log do konsoli Netlify (w produkcji zapisz do bazy)
    console.log('[RODO_CONSENT_LOG]', JSON.stringify(consentLog));
    
    // TODO: W produkcji zapisz do bazy danych
    // await saveToDatabase(consentLog);
    
    // Opcjonalnie: wyślij powiadomienie email do DPO
    // if (consentLog.consents.marketing) {
    //   await notifyDPO(consentLog);
    // }
    
    return { 
      statusCode: 200,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store, no-cache, must-revalidate',
        'X-Content-Type-Options': 'nosniff'
      },
      body: JSON.stringify({ 
        status: 'logged',
        timestamp: consentLog.timestamp,
        id: generateConsentId(consentLog)
      })
    };
  } catch(error) {
    console.error('[CONSENT_ERROR]', error);
    return { 
      statusCode: 500, 
      body: 'Internal Server Error' 
    };
  }
};

// Helper functions
function generateSessionId() {
  return 'sess_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9);
}

function generateConsentId(log) {
  // Generuj unikalny ID zgody dla referencji
  const crypto = require('crypto');
  const data = JSON.stringify(log);
  return 'consent_' + crypto.createHash('sha256').update(data).digest('hex').substr(0, 16);
}