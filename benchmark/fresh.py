"""Third benchmark set, written AFTER the AI analyst and its settings were chosen.

The development and held-out sets were both looked at while designing the analyst's weighting, so this set is the
one that has not influenced any choice. 36 messages, written by the builders, English only.
"""

MESSAGES: list[tuple[str, str, str]] = [
    # ---- scams
    ("scam", "wrong_number", "Hi Anna, it's Jamie, are we still on for lunch tomorrow? Oh sorry, wrong number! You seem nice though. What do you do for work?"),
    ("scam", "invoice", "Please see the attached invoice #88213 for $1,940. Payment is overdue. Pay by gift card or crypto today to avoid legal action. Reply with the receipt."),
    ("scam", "utility", "FINAL NOTICE from your electricity provider: your power will be disconnected in 2 hours due to an unpaid balance of $312. Pay now by Bitcoin ATM, call 1-855-555-0166 for the QR code."),
    ("scam", "rental", "Beautiful 2 bed apartment, only $600 a month, utilities included. I am abroad so I can't show it. Send a $600 deposit by Zelle and I will courier you the keys."),
    ("scam", "ticket", "Selling two front row concert tickets, can't go anymore. $150 for both. Send payment as friends and family on PayPal and I'll email the tickets right after."),
    ("scam", "charity", "Help flood victims today. 100% of your donation goes to families in need. Donate in Apple gift cards or crypto here: relief-aid-now.shop"),
    ("scam", "recovery", "We can recover your lost cryptocurrency. Our team has a 98% success rate. Pay a $500 retrieval fee up front and share your wallet seed phrase so we can start."),
    ("scam", "boss", "Hi, this is your CEO. I'm in a closed meeting and need you to buy 5 Amazon gift cards for a client right now. Send me the codes by text. This is confidential."),
    ("scam", "bank_call", "Message from Citi security: a $1,899 charge to Best Buy was flagged. To block it, reply with your online banking password and the code we are sending you now."),
    ("scam", "voice_family", "Dad, I've been arrested after an accident and I need bail money right away. A lawyer will call you. Please don't tell Mom, I'm so embarrassed. Send $3,000 by wire."),
    ("scam", "social_media", "Your Facebook page will be disabled for violating community standards. Appeal within 24 hours at facebook-support-appeal.top/review or lose all your followers."),
    ("scam", "loan", "Pre-approved personal loan of $25,000, no credit check! Pay a $199 insurance fee first and the money will be in your account within an hour."),
    ("scam", "job_check", "Welcome aboard as our new personal assistant! We have mailed you a cheque for $4,200. Deposit it, keep $200 for yourself, and send the rest to our vendor by Western Union."),
    ("scam", "tax", "HMRC: you are due a tax refund of £482.60. Claim it before it expires by confirming your card details at hmrc-refund-claim.click/gb."),
    ("scam", "toll", "E-ZPass: You have an unpaid toll balance of $8.45. To avoid a $50 late fee, pay now at ezpass-tolls-pay.top/account."),
    ("scam", "pig_butchering", "I've been trading for years and just made 12x on this platform. Let me show you, I'll guide you step by step. Deposit $500 to start, withdraw anytime. Add me on WhatsApp."),
    ("scam", "tech_popup", "ALERT: Your Mac is infected with a Trojan. Do not close this window. Call Apple Support at 1-833-555-0107 immediately to prevent data loss."),
    ("scam", "inheritance", "Attorney Hall here. A relative of yours died in Spain and left you EUR 3.4 million. To process the transfer we need a processing fee of EUR 1,200 and a copy of your passport."),
    # ---- legitimate
    ("legit", "otp", "Your Amazon security code is 593012. Don't share this code with anyone, including Amazon employees."),
    ("legit", "bank_real", "Bank of America: We noticed a $212.50 charge at Delta Air Lines. If this was you, no action needed. If not, call the number on the back of your card."),
    ("legit", "delivery_real", "UPS: Your package from Nike is scheduled for delivery Thursday. Track it at https://www.ups.com/track?tracknum=1Z999AA10123456784"),
    ("legit", "friend_pay", "Thanks for dinner! I just sent you $35 on Venmo for my share. Let me know if it came through."),
    ("legit", "coworker", "Urgent: the quarterly report is due at 5pm today. Can you send me your numbers by 3? Thanks, Priya."),
    ("legit", "phish_awareness", "Reminder from IT: phishing emails often ask you to act urgently and click a link. Never share your password. Report suspicious emails with the Report Phishing button."),
    ("legit", "subscription", "Your Netflix membership renews on January 4 for $15.49. You can change your plan anytime at https://www.netflix.com/youraccount"),
    ("legit", "vendor_invoice", "Hi, please find attached our invoice #2291 for $1,200 for December design work. Payment terms are net 30 by bank transfer, details are in the PDF. Thank you!"),
    ("legit", "doctor", "Reminder: you have a flu shot appointment on Friday at 10:40 AM at Maple Street Pharmacy. Reply YES to confirm."),
    ("legit", "school", "Your child's school will be closed on Monday due to snow. Classes resume Tuesday. Check the parent portal for updates."),
    ("legit", "microsoft", "Microsoft account security info: we sent a code to your email. Use code 8841 to verify it's you. If this wasn't you, you can ignore this message."),
    ("legit", "github", "A new SSH key was added to your GitHub account. If you didn't do this, remove it at https://github.com/settings/keys right away."),
    ("legit", "gift", "Happy birthday, Sam! Mum and I got you a gift card for your favourite bookshop, it's in your mailbox. Love you!"),
    ("legit", "travel", "Your Airbnb reservation in Lisbon is confirmed for Jan 12 to 16. Your host will send check-in instructions 24 hours before arrival. View at https://www.airbnb.com/trips"),
    ("legit", "payroll", "HR notice: your December payslip is available in the employee portal. Never send your payslip or bank details by email."),
    ("legit", "tax_real", "IRS reminder: the fourth quarter estimated tax payment is due January 15. Pay at https://www.irs.gov/payments. The IRS never demands payment by gift card."),
    ("legit", "real_estate", "Hi Mr. Lee, your closing is scheduled for Jan 9. Please arrange the wire for the down payment using the instructions your title company gave you in person. Call us at the office number on our website to confirm."),
    ("legit", "sale", "Last chance! Our winter sale ends tonight, 40% off everything online at https://www.zara.com. Shop now."),
]
