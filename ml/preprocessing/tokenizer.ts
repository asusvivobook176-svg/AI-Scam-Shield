const ENGLISH_STOPWORDS = new Set([
  'the', 'is', 'at', 'which', 'on', 'a', 'an', 'and', 'or', 'to', 'of', 'in',
  'for', 'with', 'this', 'that', 'it', 'by', 'from', 'be', 'are', 'was', 'were',
  'as', 'will', 'can', 'if', 'we', 'our', 'you', 'your', 'me', 'my', 'have', 'has',
]);

const HINDI_STOPWORDS = new Set([
  'है', 'हैं', 'था', 'थे', 'थी', 'का', 'की', 'के', 'को', 'में', 'से', 'पर',
  'और', 'या', 'यह', 'वह', 'इस', 'उस', 'एक', 'भी', 'ही', 'तो', 'कि', 'ने', 'हूं',
]);

const TAMIL_STOPWORDS = new Set([
  'ஒரு', 'இது', 'அது', 'மற்றும்', 'என்று', 'ஆகும்', 'உள்ள', 'உள்ளது', 'இந்த',
  'அந்த', 'என', 'நான்', 'நீங்கள்', 'எமது', 'உங்கள்', 'மட்டும்',
]);

function isStopword(token: string): boolean {
  return ENGLISH_STOPWORDS.has(token) || HINDI_STOPWORDS.has(token) || TAMIL_STOPWORDS.has(token);
}

export function preprocessAndTokenize(input: string): string[] {
  const nfkc = input.normalize('NFKC');
  const features: string[] = [];

  if (/https?:\/\/[^\s]*\.(?:xyz|top|click|tk|buzz|gq|ml)/i.test(nfkc)) {
    features.push('__feat_suspicious_tld__');
  }
  if (/https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i.test(nfkc)) {
    features.push('__feat_ip_url__');
  }
  if (/\b(?:bit\.ly|tinyurl\.com|rb\.gy|cutt\.ly|shorturl\.at)\b/i.test(nfkc)) {
    features.push('__feat_short_url__');
  }
  if (
    /\b(?:otp|pin|cvv|mpin|password|aadhaar|kyc|pan)\b/i.test(nfkc) ||
    /(?:ओटीपी|पिन|केवाईसी|पासवर्ड|आधार|सीवीवी|पैन|ஓடிபி|பின்|கேஒய்சி|கடவுச்சொல்|ஆதார்)/u.test(nfkc)
  ) {
    features.push('__feat_cred_keyword__');
  }
  if (
    /(?:\b(?:rs\.?|inr|usdt)\s*\d|\$\s*\d|₹\s*\d|\d[\d,]*\s*(?:रुपये|रुपए|ரூபாய்))/iu.test(nfkc)
  ) {
    features.push('__feat_money__');
  }
  if (
    /(?:\b(?:urgent|immediately|arrest|warrant|suspended|blocked|deactivate|penalty|lucky\s*draw|lottery)\b|गिरफ्तार|वारंट|ब्लॉक|मुடக்கப்படும்|கைது\s*வாரண்ட்|துண்டிக்கப்படும்|अवैध\s*सामान|சட்டவிரோத\s*பொருள்)/iu.test(
      nfkc
    )
  ) {
    features.push('__feat_threat_urgency__');
  }

  const normalized = nfkc
    .toLowerCase()
    .replace(
      /https?:\/\/([^\s/]+)([^\s]*)/g,
      (_, host: string) => ` __url__ host_${host.replace(/[^a-z0-9.-]/g, '')} `
    )
    .replace(/\p{Nd}+(?:,\p{Nd}+)*(?:\.\p{Nd}+)?/gu, ' __num__ ')
    .replace(/[^\p{L}\p{M}\p{N}_\s]/gu, ' ');

  const rawTokens = normalized
    .split(/\s+/)
    .map((w) => w.trim())
    .filter((w) => w.length >= 2 && !isStopword(w));

  const lexicalWords = rawTokens.filter(
    (w) => !w.startsWith('__') && !w.startsWith('host_')
  );

  const bigrams: string[] = [];
  for (let i = 0; i < lexicalWords.length - 1; i++) {
    bigrams.push(`bi:${lexicalWords[i]}_${lexicalWords[i + 1]}`);
  }

  // Lightweight Indic root prefix stems for agglutinative Hindi/Tamil morphology
  const stems: string[] = [];
  for (const w of lexicalWords) {
    if (/[^\u0000-\u007F]/.test(w)) {
      const chars = Array.from(w);
      if (chars.length >= 5) {
        stems.push(`stem:${chars.slice(0, 4).join('')}`);
      }
    }
  }

  return [...features, ...rawTokens, ...bigrams, ...stems];
}
