"""
detector.py - Heuristic and Machine Learning Scam & Fraud Detector for FraudGuard
Analyzes messages (SMS, email, text) and URLs using transparent rule-based heuristics
combined with an optional scikit-learn ML model.
Fully local, offline, and privacy-preserving.
"""

import os
import re
import ipaddress
import urllib.parse
from typing import Dict, Any, List, Optional

# Path to optional local ML model (resolved relative to this file)
MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "model.joblib")

_ml_pipeline = None
_ml_loaded = False


def get_ml_model():
    """Lazily load the scikit-learn model if it exists, falling back cleanly if missing or unreadable."""
    global _ml_pipeline, _ml_loaded
    if not _ml_loaded:
        try:
            if os.path.isfile(MODEL_PATH):
                import joblib
                _ml_pipeline = joblib.load(MODEL_PATH)
            else:
                _ml_pipeline = None
        except Exception as e:
            print(f"[FraudGuard] Note: Could not load ML model ({e}). Falling back to rule-based logic.")
            _ml_pipeline = None
        _ml_loaded = True
    return _ml_pipeline


# Known URL shortener domains
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "mcaf.ee", "rebrand.ly", "rb.gy",
    "cutt.ly", "shorturl.at", "t.ly"
}

# Suspicious / frequently abused TLDs
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "work",
    "click", "loan", "fit", "rest", "country", "stream", "gdn", "icu",
    "cam", "surf", "monster", "cfd"
}

# Common targeted brand names and services
KNOWN_BRANDS = [
    "sbi", "hdfc", "icici", "axis", "pnb", "rbi", "paytm", "phonepe", "gpay",
    "paypal", "chase", "wellsfargo", "bankofamerica", "citi",
    "amazon", "flipkart", "apple", "netflix", "google", "microsoft",
    "fedex", "dhl", "ups", "indiapost", "usps", "whatsapp", "telegram",
    "spotify", "incometax"
]

# Deceptive keywords often paired with brand names in phishing domains
DECEPTIVE_DOMAIN_WORDS = [
    "login", "signin", "verify", "verification", "update", "secure",
    "security", "support", "service", "auth", "portal", "billing",
    "resolve", "account", "unlock", "alert", "kyc", "unblock", "check"
]

# Urgency and threat patterns
URGENCY_PATTERNS = [
    (r"\b(account\s+(will\s+be|has\s+been|is)\s+(blocked|suspended|deactivated|closed|restricted|locked|terminated))\b",
     "Account suspension or blocking threat"),
    (r"\b(immediate(ly)?\s+action\s+(is\s+)?required|act\s+immediately|action\s+required\s+immediately)\b",
     "Pressure tactic: immediate action demanded"),
    (r"\b(verify\s+(now|immediately|your\s+details|within\s+\d+\s*(hours?|mins?|minutes?)))\b",
     "Urgent demand to verify credentials"),
    (r"\b(within\s+\d+\s*(hours?|mins?|minutes?)|today\s+only|last\s+chance|final\s+warning|final\s+notice)\b",
     "Artificial deadline or ticking clock"),
    (r"\b(unauthorized\s+(access|transaction|attempt|activity)|security\s+breach|suspicious\s+login)\b",
     "Alarmist security alert used as bait"),
    (r"\b(arrest\s+warrant|law\s+enforcement|legal\s+(action|notice|penalty)|court\s+summons|police)\b",
     "Legal intimidation or authority impersonation")
]

# Credential, financial harvesting, and upfront fee patterns
CREDENTIAL_PATTERNS = [
    (r"\b(enter|share|provide|send|confirm|verify)\s+(your\s+)?(otp|one[- ]time\s+password|pin|password|cvv|secret\s+code)\b",
     "Direct request for sensitive credentials (OTP/PIN/Password/CVV)"),
    (r"\b(verify|update)\s+(your\s+)?(bank|account|card|kyc|pan|aadhaar)\s+(details|info|number)?\b",
     "Prompt to update or verify banking or KYC information"),
    (r"\b(share|send)\s+(your\s+)?(credit\s+card|debit\s+card|netbanking)\b",
     "Request for credit/debit card or banking credentials"),
    (r"\b(wire\s+(money|transfer)|gift\s+card|western\s+union|crypto(currency)?|bitcoin\s+wallet)\b",
     "Request for non-traceable payment method (crypto/gift cards/wire)"),
    (r"\bpay\s+(a\s+)?([a-z0-9_-]+\s+)?(fee|advance|charges?|deposit|tax|money)\s+to\s+(claim|receive|release|unblock|collect|get)\b",
     "Advance-fee scam pattern (pay upfront fee/charges to claim reward or funds)"),
    (r"\b(processing\s+fee|advance\s+fee|courier\s+charge|customs\s+fee)\s+to\s+(claim|receive|deliver)\b",
     "Upfront processing charge demanded before receiving prize/delivery")
]

# Reward, lottery, and prize patterns
REWARD_PATTERNS = [
    (r"\b(you\s+have\s+won|congratulations.*(won|winner|selected))\b",
     "Unsolicited lottery or prize winning claim"),
    (r"\bclaim\s+(your\s+)?(reward|prize|gift|bonus|lottery|funds?|₹|rs\.?|\$)\b",
     "Call to claim unearned cash or prize reward"),
    (r"\b(lottery|lucky\s+draw|cash\s+prize|jackpot)\s+winner\b",
     "Classic lottery / lucky draw winner pretext"),
    (r"\bfree\s+(gift|iphone|voucher|coupons?|cash|recharge)\b",
     "Offer of high-value free goods or recharge")
]

# Regex to extract URLs from message text
URL_REGEX = re.compile(
    r'(?:https?://|www\.)[^\s<>"\'{}|\\^`]+|(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|in|xyz|top|info|site|online|co|biz|io|click|shop|app)(?:/[^\s<>"\'{}|\\^`]*)?',
    re.IGNORECASE
)


def _is_ip_address(host: str) -> bool:
    """Check if host string is a valid IPv4 or IPv6 address."""
    # Strip optional port
    host_clean = host.split(":")[0] if ":" in host and not host.startswith("[") else host
    host_clean = host_clean.strip("[]")
    try:
        ipaddress.ip_address(host_clean)
        return True
    except ValueError:
        return False


def _check_typosquatting(host: str) -> Optional[str]:
    """
    Checks for common brand typosquatting / deception like 'sbl' for 'sbi',
    'paypaI' for 'paypal', or brands embedded with hyphens and words like 'login'.
    """
    host_lower = host.lower()
    
    # Specific known typos
    typo_map = {
        "sbl": "sbi",
        "paypa1": "paypal",
        "paypai": "paypal",
        "amaz0n": "amazon",
        "g00gle": "google",
        "netfl1x": "netflix"
    }
    for typo, actual in typo_map.items():
        if typo in host_lower and actual not in host_lower:
            return f"Possible typosquatting deception: contains '{typo}' resembling '{actual}'"

    # Brand + deceptive word combination
    for brand in KNOWN_BRANDS:
        if brand in host_lower:
            for word in DECEPTIVE_DOMAIN_WORDS:
                pattern = rf"({brand}[-_]{word}|{word}[-_]{brand}|{brand}\.{word}|{word}\.{brand})"
                if re.search(pattern, host_lower):
                    return f"Suspicious brand spoofing pattern: '{brand}' paired with '{word}' in domain"

    return None


def analyze_url(raw_url: str) -> Dict[str, Any]:
    """
    Performs transparent, offline heuristic analysis on a submitted URL.
    Returns risk score, classification, detected indicators, and safety recommendations.
    """
    if not raw_url or not raw_url.strip():
        return {
            "error": "URL cannot be empty. Please enter a valid web link.",
            "is_valid": False
        }

    raw_url = raw_url.strip()
    
    # Add scheme if missing for urllib parsing
    url_to_parse = raw_url
    if not re.match(r"^[a-zA-Z]+://", raw_url):
        url_to_parse = "http://" + raw_url

    try:
        parsed = urllib.parse.urlparse(url_to_parse)
    except Exception as e:
        return {
            "error": f"Malformed URL could not be parsed: {str(e)}",
            "is_valid": False
        }

    hostname = (parsed.hostname or "").lower()
    scheme = parsed.scheme.lower()
    path = parsed.path or ""
    query = parsed.query or ""

    if not hostname:
        return {
            "error": "Could not extract a valid host domain from the provided URL.",
            "is_valid": False
        }

    indicators: List[Dict[str, str]] = []
    risk_points = 0
    
    # 1. IP Address as host check
    has_ip = _is_ip_address(hostname)
    if has_ip:
        risk_points += 35
        indicators.append({
            "category": "Host Analysis",
            "title": "IP Address Used as Hostname",
            "description": f"The URL host '{hostname}' uses a raw numerical IP address instead of a registered domain name, a hallmark of malicious or temporary phishing servers.",
            "severity": "high",
            "icon": "fa-server"
        })

    # 2. Scheme / Encryption check
    is_https = (scheme == "https")
    if not is_https:
        if scheme == "http":
            risk_points += 15
            indicators.append({
                "category": "Protocol Security",
                "title": "Unencrypted HTTP Protocol",
                "description": "The URL uses unencrypted 'http://' rather than secure 'https://'. Any data submitted can be intercepted in transit.",
                "severity": "medium",
                "icon": "fa-lock-open"
            })
        else:
            risk_points += 30
            indicators.append({
                "category": "Protocol Security",
                "title": f"Non-Standard Scheme '{scheme}:'",
                "description": "The URL uses an unusual or dangerous protocol scheme.",
                "severity": "high",
                "icon": "fa-triangle-exclamation"
            })

    # 3. URL Shortener check
    is_shortener = hostname in SHORTENER_DOMAINS
    if is_shortener:
        risk_points += 25
        indicators.append({
            "category": "Domain Obfuscation",
            "title": "URL Shortener Detected",
            "description": f"Domain '{hostname}' is a known link shortener. Shortened URLs hide the actual destination and are frequently used in scams.",
            "severity": "medium",
            "icon": "fa-link-slash"
        })

    # 4. Top-Level Domain (TLD) check
    tld = hostname.split(".")[-1] if "." in hostname else ""
    is_suspicious_tld = tld in SUSPICIOUS_TLDS
    if is_suspicious_tld:
        risk_points += 20
        indicators.append({
            "category": "Domain Analysis",
            "title": f"High-Risk Top-Level Domain (.{tld})",
            "description": f"The '.{tld}' extension has a statistically elevated association with low-cost spam, phishing, and disposable throwaway sites.",
            "severity": "medium",
            "icon": "fa-globe"
        })

    # 5. Embedded credentials / '@' symbol deception
    if "@" in raw_url:
        risk_points += 30
        indicators.append({
            "category": "URL Obfuscation",
            "title": "Embedded Credential Symbol ('@') Found",
            "description": "The '@' character in URLs is historically used to trick users into misreading the host (browsers navigate to the server specified after '@').",
            "severity": "high",
            "icon": "fa-user-ninja"
        })

    # 6. Typosquatting / Brand Spoofing check
    squatting_issue = _check_typosquatting(hostname)
    if squatting_issue:
        risk_points += 30
        indicators.append({
            "category": "Impersonation",
            "title": "Potential Brand Impersonation / Typosquatting",
            "description": squatting_issue,
            "severity": "high",
            "icon": "fa-mask"
        })

    # 7. Excessive subdomains check
    subdomain_parts = hostname.split(".")
    if len(subdomain_parts) > 4 and not has_ip:
        risk_points += 15
        indicators.append({
            "category": "Domain Analysis",
            "title": "Excessive Subdomain Nesting",
            "description": f"Host '{hostname}' has {len(subdomain_parts)-2} subdomains, which can be an attempt to camouflage fraudulent domains.",
            "severity": "medium",
            "icon": "fa-sitemap"
        })

    # 8. Suspicious keywords in path or query parameters
    path_and_query = (path + "?" + query).lower()
    suspicious_path_keywords = [
        "login", "verify", "verification", "signin", "password", "bank",
        "update", "kyc", "otp", "aadhaar", "pan", "secure-account", "wallet"
    ]
    matched_keywords = [kw for kw in suspicious_path_keywords if kw in path_and_query]
    if matched_keywords:
        risk_points += 15
        indicators.append({
            "category": "Path / Payload Analysis",
            "title": "Sensitive Keywords in URL Path",
            "description": f"URL path/query targets sensitive interactions: {', '.join(matched_keywords)}.",
            "severity": "medium",
            "icon": "fa-key"
        })

    # 9. Excessive length
    url_length = len(raw_url)
    if url_length > 85:
        risk_points += 10
        indicators.append({
            "category": "URL Structure",
            "title": "Unusually Long URL",
            "description": f"URL length is {url_length} characters. Long URLs are often engineered to bury suspicious domains off-screen on mobile displays.",
            "severity": "low",
            "icon": "fa-ruler-horizontal"
        })

    # Calculate final score and classification
    score = min(100, max(0, risk_points))
    
    if score >= 60:
        classification = "High Risk"
        color = "risk-high"
        risk_badge = "High Risk"
    elif score >= 30:
        classification = "Suspicious"
        color = "risk-suspicious"
        risk_badge = "Suspicious / Medium Risk"
    else:
        classification = "Safe / Low Risk"
        color = "risk-safe"
        risk_badge = "Safe / Low Risk"

    # Contextual recommendations
    recommendations = []
    if score >= 60:
        recommendations.append("Do not open this URL or click on it from any device.")
        recommendations.append("Never enter usernames, passwords, credit card numbers, or OTPs on this site.")
        recommendations.append("If received via message, report the sender as spam/phishing immediately.")
    elif score >= 30:
        recommendations.append("Exercise caution. Verify the official web address independently using a search engine.")
        recommendations.append("Check the browser address bar carefully for spelling errors or missing SSL certificates.")
        recommendations.append("Do not provide payment or login details unless domain ownership is verified.")
    else:
        recommendations.append("URL exhibits no standard automated scam indicators.")
        recommendations.append("Always verify that the site has a valid SSL certificate before entering credentials.")
        recommendations.append("Remember: Low-risk does not mean guaranteed safe. Novel scams can use clean domains.")

    return {
        "is_valid": True,
        "submitted_url": raw_url,
        "hostname": hostname,
        "scheme": scheme,
        "is_https": is_https,
        "url_length": url_length,
        "has_ip": has_ip,
        "is_shortener": is_shortener,
        "is_suspicious_tld": is_suspicious_tld,
        "tld": tld,
        "risk_score": score,
        "classification": classification,
        "risk_badge": risk_badge,
        "color": color,
        "indicators": indicators,
        "recommendations": recommendations,
        "disclaimer": "Totally Legit Detector provides heuristic scam-risk estimates for educational purposes. Results may contain false positives and false negatives. A low-risk result does not guarantee safety."
    }


def analyze_message(content: str, input_type: str = "General Text") -> Dict[str, Any]:
    """
    Analyzes an SMS, email, or general text message.
    Combines text pattern heuristics, embedded URL checks, and ML predictions.
    """
    if not content or not content.strip():
        return {
            "error": "Message content cannot be empty. Please enter or paste text to analyze.",
            "is_valid": False
        }

    raw_text = content.strip()
    text_lower = raw_text.lower()
    
    indicators: List[Dict[str, str]] = []
    risk_points = 0

    # 1. Extract and inspect embedded URLs
    extracted_urls = URL_REGEX.findall(raw_text)
    # Deduplicate while preserving order
    unique_urls = list(dict.fromkeys(extracted_urls))
    
    has_urls = len(unique_urls) > 0
    highest_url_score = 0
    suspicious_url_found = False
    url_details_list = []

    for url in unique_urls:
        analysis = analyze_url(url)
        if analysis.get("is_valid"):
            url_details_list.append(analysis)
            u_score = analysis.get("risk_score", 0)
            if u_score > highest_url_score:
                highest_url_score = u_score
            if u_score >= 30:
                suspicious_url_found = True

    if has_urls:
        if suspicious_url_found:
            risk_points += 25
            indicators.append({
                "category": "Link Security",
                "title": "Suspicious URL Detected in Message",
                "description": f"Message contains link(s) exhibiting scam or phishing attributes (Highest link risk score: {highest_url_score}%).",
                "severity": "high",
                "icon": "fa-link-slash"
            })
        else:
            # Low risk or standard link
            risk_points += 5
            indicators.append({
                "category": "Link Security",
                "title": "External Link Included",
                "description": "Message contains an external link. Always inspect link destination carefully.",
                "severity": "low",
                "icon": "fa-link"
            })

    # 2. Urgency and Threat Language Check (+15)
    urgency_matches = []
    for pattern, desc in URGENCY_PATTERNS:
        if re.search(pattern, text_lower):
            urgency_matches.append(desc)

    if urgency_matches:
        risk_points += 15
        indicators.append({
            "category": "Psychological Manipulation",
            "title": "Urgent or Threatening Language",
            "description": f"Detected urgency pressure: {urgency_matches[0]}.",
            "severity": "high",
            "icon": "fa-clock"
        })

    # 3. Financial and Credential Requests (+30)
    credential_matches = []
    for pattern, desc in CREDENTIAL_PATTERNS:
        if re.search(pattern, text_lower):
            credential_matches.append(desc)

    if credential_matches:
        risk_points += 30
        indicators.append({
            "category": "Data Harvesting",
            "title": "Requests Sensitive Credentials / Banking Details",
            "description": f"Direct attempt to solicit personal or financial data: {credential_matches[0]}.",
            "severity": "high",
            "icon": "fa-credit-card"
        })

    # 4. Rewards, Prizes, and Lotteries (+20)
    reward_matches = []
    for pattern, desc in REWARD_PATTERNS:
        if re.search(pattern, text_lower):
            reward_matches.append(desc)

    if reward_matches:
        risk_points += 20
        indicators.append({
            "category": "Lure & Pretext",
            "title": "Unsolicited Reward or Lottery Lure",
            "description": f"Enticing reward claim detected: {reward_matches[0]}.",
            "severity": "medium",
            "icon": "fa-gift"
        })

    # 5. Impersonation Indicators (+20)
    # Check if a known bank, service, or authority is claimed alongside requests or suspicious URLs
    claimed_entities = [b for b in KNOWN_BRANDS if re.search(rf"\b{b}\b", text_lower)]
    # Look for generic institution words
    claimed_generic = []
    if re.search(r"\b(bank|netbanking|income\s+tax|police|customs|delivery\s+agent)\b", text_lower):
        claimed_generic.append("Financial / Institutional Entity")

    impersonation_flagged = False
    if (claimed_entities or claimed_generic) and (urgency_matches or credential_matches or suspicious_url_found):
        impersonation_flagged = True
        risk_points += 20
        org_name = claimed_entities[0].upper() if claimed_entities else "Institutional Service"
        indicators.append({
            "category": "Brand Impersonation",
            "title": f"Possible Impersonation of {org_name}",
            "description": f"Message purports to represent an official entity ({org_name}) while employing pressure tactics or requesting sensitive action.",
            "severity": "high",
            "icon": "fa-building-columns"
        })

    # 6. Formatting Anomalies / Obfuscation (+10)
    caps_count = sum(1 for c in raw_text if c.isupper())
    total_letters = sum(1 for c in raw_text if c.isalpha())
    caps_ratio = (caps_count / total_letters) if total_letters > 0 else 0
    has_excessive_exclamation = bool(re.search(r"[!]{2,}", raw_text))

    if (caps_ratio > 0.45 and total_letters > 15) or has_excessive_exclamation:
        risk_points += 10
        indicators.append({
            "category": "Formatting Anomaly",
            "title": "Abnormal Formatting or Obfuscation",
            "description": "Excessive capitalization or repeated exclamation marks commonly used in spam and fraudulent broadcasts.",
            "severity": "low",
            "icon": "fa-font"
        })

    # 7. Machine Learning Model Evaluation (Optional)
    ml_model = get_ml_model()
    ml_confidence_pct = None
    ml_available = (ml_model is not None)
    
    if ml_available:
        try:
            # Predict probability of class 1 (Scam / Fraud)
            prob_fraud = float(ml_model.predict_proba([raw_text])[0][1])
            ml_confidence_pct = int(prob_fraud * 100)
            
            # Incorporate ML signal into score
            if prob_fraud >= 0.70:
                risk_points += int(prob_fraud * 20)
                if not any(ind["category"] == "AI Model Analysis" for ind in indicators):
                    indicators.append({
                        "category": "AI Model Analysis",
                        "title": "Machine Learning Model High-Risk Signal",
                        "description": f"Trained text classifier predicts {ml_confidence_pct}% statistical alignment with known scam/phishing patterns.",
                        "severity": "high" if prob_fraud >= 0.85 else "medium",
                        "icon": "fa-brain"
                    })
            elif prob_fraud <= 0.15:
                # Moderate dampening for clearly normal conversation
                risk_points = max(0, risk_points - 5)
        except Exception as e:
            print(f"[FraudGuard] ML prediction error: {e}")
            ml_confidence_pct = None

    # Calculate final score and classification
    score = min(100, max(0, risk_points))

    if score >= 60:
        classification = "High Risk"
        color = "risk-high"
        risk_badge = "High Risk"
    elif score >= 30:
        classification = "Suspicious"
        color = "risk-suspicious"
        risk_badge = "Suspicious / Medium Risk"
    else:
        classification = "Safe / Low Risk"
        color = "risk-safe"
        risk_badge = "Safe / Low Risk"

    # Determine Domain Status and Tone
    domain_status = "None"
    if has_urls:
        if suspicious_url_found or highest_url_score >= 60:
            domain_status = "Suspicious / Unverified"
        elif highest_url_score >= 30:
            domain_status = "Caution Advised"
        else:
            domain_status = "No Known Issues"

    if urgency_matches:
        sentiment_tone = "Urgent / Threatening"
    elif reward_matches:
        sentiment_tone = "Promotional / Reward"
    elif credential_matches:
        sentiment_tone = "Data Solicitation"
    else:
        sentiment_tone = "Neutral / Informational"

    # Contextual safety recommendations
    recommendations = []
    if score >= 60:
        recommendations.append("Do not click on any links or dial telephone numbers listed in this message.")
        recommendations.append("Do not share passwords, OTPs, PINs, or banking details under any circumstances.")
        recommendations.append("Verify directly through the organization's official application or customer care number.")
        recommendations.append("Report this message as spam/fraud to your telecom provider and local cybercrime portal.")
    elif score >= 30:
        recommendations.append("Verify the sender's identity through official, trusted channels before taking any action.")
        recommendations.append("Never provide sensitive credentials in response to an unsolicited communication.")
        recommendations.append("Inspect any links manually rather than tapping or clicking directly.")
    else:
        recommendations.append("No immediate scam indicators detected based on standard heuristic rules.")
        recommendations.append("Always verify unexpected payment requests, even from seemingly familiar contacts.")
        recommendations.append("Totally Legit Detector heuristic score is advisory. A low-risk result does not guarantee safety.")

    # Model confidence display
    display_confidence = f"{ml_confidence_pct}%" if ml_confidence_pct is not None else f"{score}%"

    return {
        "is_valid": True,
        "input_type": input_type,
        "content": raw_text,
        "risk_score": score,
        "classification": classification,
        "risk_badge": risk_badge,
        "color": color,
        "indicators": indicators,
        "recommendations": recommendations,
        "details": {
            "message_type": input_type,
            "contains_url": "Yes" if has_urls else "No",
            "url_count": len(unique_urls),
            "domain_status": domain_status,
            "sentiment_tone": sentiment_tone,
            "model_confidence": display_confidence,
            "ml_available": ml_available,
            "highest_url_score": highest_url_score
        },
        "url_analyses": url_details_list,
        "disclaimer": "Totally Legit Detector provides heuristic scam-risk estimates for educational purposes. Results may contain false positives and false negatives. A low-risk result does not guarantee safety."
    }


def is_standalone_url(raw_input: str) -> bool:
    """Return True when the submitted text is a single standalone URL or bare host/IP."""
    text = raw_input.strip()
    if not text or any(ch.isspace() for ch in text):
        return False
    if re.match(r"^(?:https?|ftp)://", text, re.IGNORECASE) or text.lower().startswith("www."):
        return True
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/[^\s]*)?$", text):
        return True
    if re.match(r"^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?::\d+)?(?:/[^\s]*)?$", text):
        return True
    return False


def analyze_any(raw_input: str) -> Dict[str, Any]:
    """
    Auto-detects whether the unified search input is a standalone URL or a message
    (SMS, Email, or General Text) and routes it to the matching detector.
    """
    if not raw_input or not raw_input.strip():
        return {
            "error": "Input cannot be empty. Paste an SMS, email, or URL to analyze.",
            "is_valid": False
        }

    text = raw_input.strip()
    if is_standalone_url(text):
        result = analyze_url(text)
        if result.get("is_valid"):
            result["input_type"] = "URL"
        return result

    lower = text.lower()
    if any(marker in lower for marker in ("subject:", "from:", "dear customer", "dear subscriber", "dear user")) or re.search(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b", lower):
        inferred_type = "Email"
    elif len(text) <= 240:
        inferred_type = "SMS"
    else:
        inferred_type = "General Text"

    return analyze_message(text, input_type=inferred_type)
