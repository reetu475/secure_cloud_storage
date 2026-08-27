from twilio.rest import Client
import os

account_sid = os.getenv("TWILIO_ACCOUNT_SID")
auth_token = os.getenv("TWILIO_AUTH_TOKEN")

client = Client(account_sid, auth_token) if account_sid and auth_token else None

TWILIO_PHONE = os.getenv("TWILIO_PHONE")

def send_otp_sms(phone, otp):
    if client is None or not TWILIO_PHONE:
        raise RuntimeError("Twilio credentials are not configured")

    message = client.messages.create(
        body=f"Your OTP is {otp}",
        from_=TWILIO_PHONE,
        to=phone
    )

    return message.sid