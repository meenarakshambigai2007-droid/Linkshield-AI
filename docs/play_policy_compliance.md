# Google Play Policy Compliance Note (SMS & Notification Access)

Google Play strictly restricts permissions that access private messages (`READ_SMS`, `RECEIVE_SMS`, `BIND_NOTIFICATION_LISTENER_SERVICE`). LinkShield AI is designed to follow least-privilege and Google Play User Data policies:

## 1. Permission Strategy
- **Primary automatic detection**: Uses `BIND_NOTIFICATION_LISTENER_SERVICE` (`MessageNotificationListener`) rather than requesting `READ_SMS` or `RECEIVE_SMS` (which Google Play limits almost exclusively to default SMS/Dialer handlers).
- **Manual fallback (`ACTION_SEND`)**: Registers as a `text/plain` Share target (`ShareScanActivity`) so users can always check links manually without granting notification access.
- **Optional Family Alert (`SEND_SMS`)**: Only used when an elderly user or caregiver explicitly enables Family Alert and grants runtime permission. For Play Store distribution where `SEND_SMS` is restricted, replace direct `SmsManager` calls with either a backend push/WhatsApp alert webhook or `Intent.ACTION_SENDTO` (`smsto:`).

## 2. Data Minimisation & Prominent Disclosure
- **Step-by-step onboarding**: Explains each permission in plain language on its own screen before opening Android system settings.
- **No message storage**: Incoming message text is never written to Room, disk, or server logs. Local history stores only the query-stripped domain/URL, verdict, primary plain-language reason, and timestamp.
- **User control**: Settings provides independent toggles to disable Auto-Scan, disable sending message wording to the backend (URL-only check), and clear all local history.
- **Play Console Declarations Required**:
  1. Prominent in-app disclosure + Privacy Policy URL describing notification text inspection for anti-phishing protection.
  2. Data Safety form declaring ephemeral in-transit processing of URLs/optional message text with no third-party sharing or ad tracking.
  3. If `SEND_SMS` is included in a release build, submit the Permissions Declaration Form or remove `SEND_SMS` in favor of a caregiver push notification service.
