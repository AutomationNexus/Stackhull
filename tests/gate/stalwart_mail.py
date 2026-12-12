#!/usr/bin/env python3
"""SMTP/IMAP probes for ``stalwart_upgrade_gate.sh``: standalone, stdlib only.

Passwords come from 0600 files (never argv) and are never printed; an error prints its class only.

    stalwart_mail.py --host HOST OP ...

OP:
  send   PORT FROM TO SUBJECT PWFILE   one message over 25 (no auth) or 587 (STARTTLS + AUTH as FROM); prints OK
  uids   PORT USER PWFILE              the INBOX as ``UIDVALIDITY UID SUBJECT`` lines over IMAP 143 (STARTTLS) or 993
  wait   PORT USER PWFILE SUBJECT      polls up to 60 s for a message with SUBJECT in the INBOX; prints its UID
The certificate is not verified: the gate host is a sandbox with its own CA, the point here is the protocol.
"""

from __future__ import annotations

import email
import imaplib
import smtplib
import ssl
import sys
import time

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def _pw(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


def _imap(host: str, port: int, user: str, pwfile: str) -> imaplib.IMAP4:
    if port == 993:
        c: imaplib.IMAP4 = imaplib.IMAP4_SSL(host, 993, ssl_context=CTX, timeout=20)
    else:
        c = imaplib.IMAP4(host, port, timeout=20)
        c.starttls(ssl_context=CTX)
    _auth(lambda u: c.login(u, _pw(pwfile)), user, pwfile, imaplib.IMAP4.error)
    return c


def _auth(login, user: str, pwfile: str, err: type[Exception]) -> None:
    """Log in as the login form that last worked for this account, then the other one.

    Stalwart 0.15 logs in by principal name (the local part); 1.x may want the full address. The form that worked is
    kept in ``<pwfile>.login`` so a run fails at most once per switch, not on every probe (auto-ban).
    """
    forms = [user.split("@", 1)[0], user]
    memo = pwfile + ".login"
    try:
        with open(memo, encoding="utf-8") as fh:
            last = fh.read().strip()
        if last in forms:
            forms.remove(last)
            forms.insert(0, last)
    except OSError:
        pass
    for i, form in enumerate(forms):
        try:
            login(form)
        except err:
            if i == len(forms) - 1:
                raise
            continue
        with open(memo, "w", encoding="utf-8") as fh:
            fh.write(form)
        return


def _junk(c: imaplib.IMAP4) -> list[str]:
    """The mailboxes flagged ``\\Junk`` (special-use): a sandbox without DNS scores inbound mail on 25 as spam."""
    typ, data = c.list()
    out = []
    for line in data if typ == "OK" else []:
        text = line.decode(errors="replace") if isinstance(line, bytes) else ""
        if "\\junk" in text.lower().split(")", 1)[0]:
            name = text.rsplit(" ", 1)[-1] if not text.endswith('"') else '"' + text.rstrip('"').rsplit('"', 1)[-1] + '"'
            out.append(name)
    return out


def _inbox(c: imaplib.IMAP4) -> list[tuple[str, str, str]]:
    """INBOX then the Junk mailboxes, as ``(UIDVALIDITY, UID, SUBJECT)``: delivery is the point, not the spam score."""
    out = []
    for box in ["INBOX", *_junk(c)]:
        if c.select(box, readonly=True)[0] != "OK":
            continue
        validity = (c.response("UIDVALIDITY")[1] or [b"0"])[0].decode()
        typ, data = c.uid("search", None, "ALL")
        for uid in (data[0] or b"").split():
            typ, msg = c.uid("fetch", uid, "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
            subject = email.message_from_bytes(msg[0][1]).get("Subject", "") if typ == "OK" and msg and msg[0] else ""
            out.append((validity, uid.decode(), str(subject).strip()))
    return out


def main(argv: list[str]) -> int:
    """Run one op; return the exit code."""
    host, op, a = argv[1], argv[2], argv[3:]
    try:
        if op == "send":
            port, frm, to, subject, pwfile = int(a[0]), a[1], a[2], a[3], a[4]
            msg = email.message.EmailMessage()
            msg["From"], msg["To"], msg["Subject"] = frm, to, subject
            msg.set_content("stalwart upgrade gate message")
            with smtplib.SMTP(host, port, timeout=30) as s:
                s.starttls(context=CTX)
                if port == 587:
                    _auth(lambda u: s.login(u, _pw(pwfile)), frm, pwfile, smtplib.SMTPAuthenticationError)
                s.send_message(msg)
            print("OK")
        elif op == "uids":
            c = _imap(host, int(a[0]), a[1], a[2])
            for validity, uid, subject in _inbox(c):
                print(validity, uid, subject)
            c.logout()
        elif op == "wait":
            end = time.monotonic() + 60
            while time.monotonic() < end:
                c = _imap(host, int(a[0]), a[1], a[2])
                found = [u for _v, u, s in _inbox(c) if s == a[3]]
                c.logout()
                if found:
                    print(found[0])
                    return 0
                time.sleep(3)
            print("NO timeout")
            return 1
        else:
            print(f"unknown op {op}", file=sys.stderr)
            return 2
    except (OSError, smtplib.SMTPException, imaplib.IMAP4.error, ValueError, IndexError) as exc:
        print(f"NO {type(exc).__name__}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
