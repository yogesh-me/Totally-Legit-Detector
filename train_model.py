"""
train_model.py - FraudGuard ML Model Training Script
Trains a lightweight text classification model (TF-IDF + Logistic Regression / Naive Bayes)
on representative scam, phishing, spam, and legitimate message samples.
Saves the trained pipeline locally to data/model.joblib.
"""

import os
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report

# High quality representative dataset of legitimate and scam/phishing messages
# Suitable for offline, fast training without external API or heavy download
DATASET = [
    # --- SCAM / PHISHING / FRAUD SAMPLES (Label: 1) ---
    ("Your SBI account will be blocked today. Click here to verify your details: http://sbl-login.net", 1),
    ("Your bank account will be blocked. Verify your OTP immediately at http://example-login.net", 1),
    ("Congratulations! You have won a free prize of Rs 1,00,000. Pay a processing fee to claim your reward.", 1),
    ("Dear customer, your HDFC netbanking access is suspended due to KYC pending. Update KYC now at http://hdfc-kyc-update.com", 1),
    ("URGENT: Unauthorized login detected on your Netflix account. Confirm your password here: http://netflix-verify.xyz", 1),
    ("You have won a lottery of $50,000! Call now or send your bank details to claim immediately.", 1),
    ("Your electricity power will be disconnected tonight at 9:30 PM because bill not updated. Call electricity officer now: 9876543210", 1),
    ("Amazon Security: Unusual sign-in attempt from Russia. If this wasn't you, verify identity at http://amazon-auth-check.top", 1),
    ("Income Tax Refund of Rs 24,500 has been approved. Enter your bank account and CVV to credit money immediately.", 1),
    ("Act immediately! Your PayPal account has been restricted. Login at http://192.168.1.50/paypal to lift restriction.", 1),
    ("Dear user, you have been selected for a free iPhone 15 gift. Click http://bit.ly/claim-free-iphone to claim now.", 1),
    ("Final Notice: Your credit card payment failed. Share your 16 digit card number and OTP to avoid legal penalties.", 1),
    ("Work from home and earn Rs 5000 daily with simple YouTube like tasks! Join Telegram channel now: http://tinyurl.com/earn-easy", 1),
    ("FedEx: Your package delivery is on hold due to missing address fee. Pay $1.99 at http://fedx-package-release.click", 1),
    ("Your Paytm wallet is temporarily locked. Complete biometric verification with OTP sent to your phone immediately.", 1),
    ("You have received ₹50,000 via Google Pay scratch card! Click http://reward-scratch.xyz to redeem directly to bank.", 1),
    ("Urgent legal summons issued in your name for tax evasion. Call investigator at 800-123-4567 within 2 hours or face arrest.", 1),
    ("ICICI Alert: Your debit card is blocked. Send SMS with your card PIN to unblock immediately.", 1),
    ("Free ₹1,000 recharge coupon! Click here and share with 10 WhatsApp groups to activate: http://free-recharge.top", 1),
    ("Apple ID Alert: Your account was locked for security reasons. Verify password at http://appleid-security-unlock.xyz", 1),
    ("Dear subscriber, your SIM card will be deactivated in 24 hours. Call customer care or verify Aadhaar details now.", 1),
    ("Investment opportunity! Double your Bitcoin in 48 hours guaranteed. Deposit to wallet address: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 1),
    ("Your Axis bank reward points worth Rs 7,500 are expiring today. Redeem cash to your account at http://axis-points-redeem.com", 1),
    ("Suspicious activity on your account. Download our remote support app AnyDesk and provide code to technician.", 1),
    ("You have won second prize in Dubai Shopping Festival! Send processing charge of 2,000 to receive cheque.", 1),

    # --- LEGITIMATE / HAM SAMPLES (Label: 0) ---
    ("Hi, we are meeting at the library at 4 PM. See you there.", 0),
    ("Your electricity bill of Rs 2,430 has been generated. Due date is 25th Oct. Download your bill from official portal.", 0),
    ("Hey Mom, I reached the hostel safely. Will call you after dinner.", 0),
    ("Your appointment with Dr. Sharma is confirmed for tomorrow at 10:30 AM at City Clinic.", 0),
    ("Your Swiggy order has been picked up by the delivery partner and is on the way.", 0),
    ("Team meeting has been rescheduled to Thursday 3:00 PM in Conference Room B. Agenda attached.", 0),
    ("Your package from Amazon was delivered to your front porch. Thank you for shopping with us.", 0),
    ("Reminder: Project submission deadline is Friday at 11:59 PM on Google Classroom.", 0),
    ("Dear customer, Rs 500.00 was debited from account ending in 1234 at ATM on 22-Oct. Avail balance: Rs 15,400.", 0),
    ("Can you please send me the lecture notes for digital signal processing when you are free?", 0),
    ("Your Uber ride is arriving in 3 minutes. Driver: Rajesh, Vehicle: Swift Dzire MH02AB1234.", 0),
    ("Happy Birthday Priya! Wishing you a fantastic year ahead filled with joy and success.", 0),
    ("Your train ticket for PNR 4521789632 is confirmed. Coach B3, Seat 24. Train departs at 06:15 AM.", 0),
    ("Hello, please find attached the quarterly financial summary report for your review.", 0),
    ("Your OTP for logging into your account is 482910. Do not share this OTP with anyone, including bank staff.", 0),
    ("Hi John, thanks for your email. I will review the pull request by tomorrow morning.", 0),
    ("Your monthly mobile postpaid bill of Rs 499 is now ready. Pay via your telecom provider app.", 0),
    ("Good morning everyone, college sports day registration is now open in the gym office.", 0),
    ("Thanks for dining with us at Olive Bistro! We hope you enjoyed your meal. Rate us on Google Maps.", 0),
    ("Let's plan for the weekend trek to Sinhagad Fort. Weather looks great for Saturday.", 0),
    ("Flight 6E-204 to Delhi is now boarding at Gate 14. Please have your boarding pass ready.", 0),
    ("Hey, don't forget to return the python programming book to the library today.", 0),
    ("The college bus will leave 15 minutes early today due to road maintenance.", 0),
    ("Your subscription to Spotify Premium has been renewed. Next billing date: 23-Nov-2026.", 0),
    ("Dinner is ready! Come downstairs when you finish your assignment.", 0),
]


def train_and_save_model(output_path="data/model.joblib"):
    """Trains a TF-IDF + Logistic Regression classifier and saves it."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    texts, labels = zip(*DATASET)
    
    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2),
            lowercase=True,
            stop_words="english",
            max_features=500,
            token_pattern=r"(?u)\b\w+\b|[₹$]"
        )),
        ("classifier", LogisticRegression(C=1.0, random_state=42, max_iter=200))
    ])
    
    print(f"Training ML model with {len(DATASET)} representative samples...")
    pipeline.fit(texts, labels)
    
    # Quick self-evaluation
    predictions = pipeline.predict(texts)
    print("\nTraining Set Evaluation:")
    print(classification_report(labels, predictions, target_names=["Legitimate (Ham)", "Scam / Fraud"]))
    
    joblib.dump(pipeline, output_path)
    print(f"Model successfully saved to: {output_path}")
    return pipeline


if __name__ == "__main__":
    train_and_save_model()
