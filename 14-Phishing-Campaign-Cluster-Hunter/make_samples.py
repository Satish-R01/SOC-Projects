"""Generates fake .eml files for the lab (all domains are .example, nothing real)."""
from email.message import EmailMessage
from pathlib import Path

OUT = Path(__file__).resolve().parent / "samples" / "emails"
OUT.mkdir(parents=True, exist_ok=True)
N = 0


def mk(frm, to, subj, text, html=None, reply_to=None, auth="spf=pass dkim=pass dmarc=pass", attach=None, rpath=None, date="Mon, 07 Dec 2026 09:%02d:00 +0000"):
    global N
    N += 1
    m = EmailMessage()
    m["From"] = frm
    m["To"] = to
    m["Subject"] = subj
    m["Date"] = date % (N % 60)
    m["Message-ID"] = f"<{N:04d}@mail.lab.example>"
    m["Return-Path"] = rpath or frm.split("<")[-1].strip(">")
    m["Authentication-Results"] = "mx.corp.example; " + auth
    if reply_to:
        m["Reply-To"] = reply_to
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data in (attach or []):
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    (OUT / f"{N:02d}.eml").write_bytes(bytes(m))


BAD = "spf=fail dkim=none dmarc=fail"
# Campaign A: credential phish, lookalike Microsoft domain
for u in ["asha", "ravi", "meena", "john", "priya"]:
    mk('"Microsoft Account Team" <security@micr0soft-support.example>', f"{u}@corp.example",
       "Action required: your password expires today",
       "Verify your password immediately: https://login.micr0soft-support.example/verify?u=" + u,
       html='<p>Your password expires today.</p><a href="https://login.micr0soft-support.example/verify?u=%s">https://office.com/login</a>' % u,
       reply_to="helpdesk@gmail-support.example", auth=BAD, rpath="bounce@mailer.badhost.example")
# Campaign B: invoice with risky attachment, same attachment bytes
for u in ["accounts", "finance", "ravi"]:
    mk('"DHL Express" <billing@dhl-parcels.example>', f"{u}@corp.example",
       "Final notice: invoice overdue", "Please open the attached invoice.",
       attach=[("invoice_2026.pdf.html", b"<html>lab-sample-attachment-b</html>")], auth="spf=softfail dkim=none dmarc=fail")
# Campaign C: shortener / IP URL smishing-like via mail
for u in ["john", "priya"]:
    mk("noreply@docusign-secure.example", f"{u}@corp.example", "Document ready for signature",
       "Review: http://203.0.113.50/sign/doc and https://tinyurl.example/x9Kq",
       html='<a href="http://203.0.113.50/sign/doc">Review document</a>', auth="spf=fail dkim=none dmarc=none")
# Punycode single mail
mk("support@xn--paypa-7ve.example", "meena@corp.example", "Your PayPal account is suspended",
   "Verify now https://xn--paypa-7ve.example/login", auth=BAD, reply_to="x@other.example")
# Benign
mk("newsletter@news.vendor.example", "asha@corp.example", "Monthly product newsletter", "Hello! Release notes inside. https://news.vendor.example/notes")
mk("hr@corp.example", "ravi@corp.example", "Holiday calendar 2027", "Attached is the calendar.", attach=[("holidays.pdf", b"%PDF-lab")])
mk('"Microsoft" <no-reply@microsoft.com>', "john@corp.example", "Your Microsoft 365 invoice", "Invoice available in the admin portal.")
