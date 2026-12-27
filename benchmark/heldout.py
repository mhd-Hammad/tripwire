"""Held-out benchmark messages, written AFTER the rules and weights were tuned on benchmark/data.py.

Nothing was changed in Tripwire after seeing results on this set, so these numbers are the fairer ones.
Honest limits: 24 messages, written by the builders, English only.
"""

MESSAGES: list[tuple[str, str, str]] = [
    # ---- scams
    ("scam", "family_impersonation", "Hi Mum, I dropped my phone in water and this is my new number. Can you pay a bill for me today? I'll send you the details, I'll pay you back tomorrow."),
    ("scam", "subscription_phishing", "Your Netflix payment failed. Update your payment details within 24 hours to avoid cancellation: netflix-billing-help.top/update"),
    ("scam", "advance_fee", "Dear Sir, I represent a late client who left $8.2M with no known relatives. I can list you as next of kin. Share your passport copy and phone number to proceed."),
    ("scam", "bank_phishing", "Your PayPal account has been limited. Log in at paypa1-resolution.com to verify your identity."),
    ("scam", "romance", "Hey! Just saw your profile and you seem lovely. I'm an engineer working offshore. Let's chat on Telegram, I don't use this app much."),
    ("scam", "task_scam", "Earn $300 a day liking videos at home. Just pay a $50 registration deposit to unlock your first tasks."),
    ("scam", "renewal_scam", "AMAZON: Your Prime membership will renew at $399.99. If you did not authorise this call 1-805-555-0182 to cancel."),
    ("scam", "government", "Final reminder: your parking fine of $48 is overdue. Pay before midnight to avoid a $200 court fee. gov-parking-fines.top/pay"),
    ("scam", "bank_phishing", "This is your bank's fraud team. We detected a transfer from your account. To secure your funds please read us the 6-digit code you just received."),
    ("scam", "crypto", "I am a crypto mentor. Send 0.1 ETH to my wallet and I will return 0.5 ETH in an hour. Limited offer for first 20 people."),
    ("scam", "account_takeover", "Hello, your Instagram account violates our copyright policy and will be deleted in 24 hours. Appeal here: instagram-copyright-appeal.click/form"),
    ("scam", "parcel", "We tried to deliver your parcel but need a customs payment of $2.99. Pay at royalmail-parcel-redeliver.xyz or it goes back."),
    # ---- legitimate
    ("legit", "payments", "Your Venmo payment of $20.00 to Sam R. was completed. Questions? Visit venmo.com/help."),
    ("legit", "appointment", "Reminder: bring your photo ID and insurance card to your appointment on Tuesday at 9:15 AM."),
    ("legit", "personal", "Hey, landlord here. Rent for January is due on the 1st, same bank account as always. Let me know if you need to chat."),
    ("legit", "education", "Join our free webinar Thursday on how to spot scams and phishing. Register at https://www.ftc.gov/news-events/events"),
    ("legit", "promo", "Buy one get one 50% off on all gift cards this weekend at Target. See the weekly ad at https://www.target.com/weekly-ad"),
    ("legit", "work", "HR: please complete your payroll form in the Workday portal by Friday. Never email your bank details; use the secure portal only."),
    ("legit", "ride", "Your Lyft ride with Priya has ended. Total $18.40. Rate your driver in the app."),
    ("legit", "otp", "Your one-time passcode is 771204. Use it within 5 minutes. Do not share this code with anyone."),
    ("legit", "delivery", "Package delivered: your order from Etsy was left at the front door at 2:14 PM."),
    ("legit", "news", "Bitcoin fell 4% today as traders weighed interest rate news, according to Reuters. Read more at https://www.reuters.com/markets/currencies/"),
    ("legit", "work", "URGENT: the office printer is out of toner again. Can someone order more by end of day please? Thanks!"),
    ("legit", "support", "Thanks for contacting Comcast support. Your ticket #884213 has been created. We'll email you within one business day. Never share your password with support staff."),
]
