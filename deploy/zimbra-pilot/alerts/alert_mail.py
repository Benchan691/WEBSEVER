from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import format_datetime
from html import escape
import smtplib
import ssl


@dataclass(frozen=True)
class Relay:
    host: str
    port: int
    mode: str
    sender: str
    ca_file: str | None = None
    username: str = ""
    password: str = ""
    app_name: str = "Testnews"

    def __post_init__(self):
        if self.mode not in {"starttls", "implicit_tls"}:
            raise ValueError("The SMTP relay requires a TLS mode.")
        if bool(self.username) != bool(self.password):
            raise ValueError("Supply both SMTP credentials or use the relay's source allowlist.")
        if not self.host or not 1 <= self.port <= 65535:
            raise ValueError("Supply a valid SMTP relay host and port.")
        if self.app_name not in {"Testnews", "CITIC_VULNEWS"}:
            raise ValueError("Unexpected maintenance email branding.")
        Address(addr_spec=self.sender)


@dataclass(frozen=True)
class Delivery:
    accepted: set[str]
    rejected: set[str]
    error: str = ""


def make_message(relay, settings, incident, test=False):
    alert = incident["alert"]
    hong_kong = timezone(timedelta(hours=8))
    detected = datetime.fromtimestamp(incident["since"], hong_kong).strftime("%Y-%m-%d %H:%M:%S HKT")
    label = "DELIVERY TEST" if test else "ACTION REQUIRED"
    color = "#075985" if test else "#9f1c31"
    tint = "#e6f4fd" if test else "#fff0f2"
    rows = [
        ("Affected", alert["target"]),
        ("Observed", alert["error"]),
        ("Impact", alert["impact"]),
        ("Next step", alert["action"]),
    ]
    if not test:
        rows.insert(2, ("First failed check", detected))
    plain = "\n".join([
        f"{relay.app_name.upper()} OPERATIONS", label, alert["title"], "",
        *(f"{name}: {value}" for name, value in rows),
    ])
    html_rows = "".join(
        f'<tr><td style="padding:9px 0;border-top:1px solid #e2e8f0;font-size:14px;line-height:1.5;">'
        f'<strong style="color:#172554;">{escape(name)}</strong><br>{escape(value)}</td></tr>'
        for name, value in rows
    )
    body = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"></head>
<body style="margin:0;background:#eef2f7;color:#334155;font-family:Arial,Helvetica,sans-serif;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef2f7;">
<tr><td align="center" style="padding:22px 12px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:540px;background:#ffffff;border:1px solid #dce3ed;border-radius:12px;">
<tr><td style="padding:15px 24px;background:#172554;color:#ffffff;border-radius:11px 11px 0 0;font-size:14px;font-weight:bold;">{escape(relay.app_name)} Operations</td></tr>
<tr><td style="padding:20px 24px 15px;">
<span style="display:inline-block;padding:5px 9px;border-radius:4px;background:{tint};color:{color};font-size:11px;font-weight:bold;letter-spacing:.08em;">{label}</span>
<h1 style="margin:10px 0 13px;color:#0f172a;font-size:22px;line-height:1.25;">{escape(alert['title'])}</h1>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0">{html_rows}</table>
</td></tr></table></td></tr></table></body></html>"""
    message = EmailMessage()
    message["Subject"] = f"[{relay.app_name}] {alert['title']}"
    message["From"] = Address(display_name=f"{relay.app_name} Operations", addr_spec=relay.sender)
    message["To"] = ", ".join(settings["to"])
    if settings["cc"]:
        message["Cc"] = ", ".join(settings["cc"])
    message["Date"] = format_datetime(datetime.now(timezone.utc))
    message["Message-ID"] = f"<{incident['id']}@{relay.sender.rsplit('@', 1)[1]}>"
    message.set_content(plain)
    message.add_alternative(body, subtype="html")
    return message


def send(relay, settings, incident, recipients, test=False):
    if relay is None:
        return Delivery(set(), set(), "SMTP relay is unconfigured")
    message = make_message(relay, settings, incident, test)
    smtp = None
    try:
        context = ssl.create_default_context(cafile=relay.ca_file)
        if relay.mode == "implicit_tls":
            smtp = smtplib.SMTP_SSL(relay.host, relay.port, context=context, timeout=5)
        else:
            smtp = smtplib.SMTP(relay.host, relay.port, timeout=5)
            smtp.starttls(context=context)
        if relay.username:
            smtp.login(relay.username, relay.password)
        try:
            refused = smtp.send_message(message, from_addr=relay.sender, to_addrs=recipients)
        except smtplib.SMTPRecipientsRefused as error:
            refused = error.recipients
    except smtplib.SMTPResponseException as error:
        return Delivery(set(), set(), f"SMTP error {error.smtp_code}")
    except (OSError, smtplib.SMTPException) as error:
        return Delivery(set(), set(), f"SMTP {type(error).__name__}")
    finally:
        if smtp is not None:
            smtp.close()
    rejected = {address for address, (code, _) in refused.items() if 500 <= code < 600}
    return Delivery(set(recipients) - refused.keys(), rejected, "SMTP refused recipients" if refused else "")
